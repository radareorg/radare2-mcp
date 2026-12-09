/* r2mcp - MIT - Copyright 2025-2026 - pancake */

#include <r_core.h>
#include "r2mcp.h"
#include "tools.h"
#include "validation.h"
#include "path.inc.c"
#include "utils.inc.c"
#include "jsonrpc.h"

extern ToolSpec tool_specs[];

// Parameter validation helpers
static inline bool validate_required_string_param(RJson *args, const char *param_name, const char **out_value) {
	const char *value = r_json_get_str (args, param_name);
	if (value) {
		*out_value = value;
		return true;
	}
	return false;
}

static RNum *tool_num(ServerState *ss) {
	return ss->rstate->core? ss->rstate->core->num: NULL;
}

static bool validate_address_param(ServerState *ss, RJson *args, const char *param_name, ut64 *out_value) {
	return parse_math_expression (tool_num (ss), r_json_get_str (args, param_name), out_value);
}

static char *jsonrpc_error_numeric_param(const char *param_name) {
	char *message = r_str_newf ("Invalid parameter '%s': expected a valid numeric expression", param_name);
	char *response = jsonrpc_error_response (-32602, message, NULL, NULL);
	free (message);
	return response;
}

static bool rjson_get_int_param(ServerState *ss, RJson *args, const char *param_name, int *out_value) {
	const RJson *field = r_json_get (args, param_name);
	if (!field) {
		return false;
	}
	st64 value;
	if (field->type == R_JSON_INTEGER) {
		value = field->num.s_value;
	} else if (field->type == R_JSON_DOUBLE) {
		if (!(field->num.dbl_value >= INT_MIN && field->num.dbl_value <= INT_MAX)) {
			return false;
		}
		*out_value = (int)field->num.dbl_value;
		return true;
	} else if (field->type == R_JSON_STRING) {
		ut64 parsed;
		if (!parse_math_expression (tool_num (ss), field->str_value, &parsed)) {
			return false;
		}
		value = (st64)parsed;
	} else {
		return false;
	}
	if (value < INT_MIN || value > INT_MAX) {
		return false;
	}
	*out_value = (int)value;
	return true;
}

static bool rjson_get_baddr_param(RJson *args, ut64 *out_baddr, char **out_error) {
	const RJson *field = r_json_get (args, "baddr");
	*out_baddr = UT64_MAX;
	if (out_error) {
		*out_error = NULL;
	}
	if (!field) {
		return true;
	}
	if (field->type != R_JSON_STRING || R_STR_ISEMPTY (field->str_value)) {
		if (out_error) {
			*out_error = strdup ("Invalid parameter 'baddr': expected numeric string");
		}
		return false;
	}
	if (!parse_math_expression (NULL, field->str_value, out_baddr)) {
		if (out_error) {
			*out_error = strdup ("Invalid parameter 'baddr': expected numeric expression");
		}
		return false;
	}
	return true;
}

// Read an optional boolean flag using radare2's standard string forms.
static bool rjson_get_bool_flag(RJson *args, const char *param_name) {
	const RJson *field = r_json_get (args, param_name);
	if (!field) {
		return false;
	}
	switch (field->type) {
	case R_JSON_BOOLEAN:
		return field->num.u_value != 0;
	case R_JSON_INTEGER:
		return field->num.s_value != 0;
	case R_JSON_DOUBLE:
		return field->num.dbl_value != 0;
	case R_JSON_STRING:
		return r_str_is_true (field->str_value);
	default:
		break;
	}
	return false;
}

static char *tool_cmd_response(char *res);
static char *tool_cmd_response_page(ServerState *ss, char *res, char *logs, RJson *tool_args);
static char *filter_lines_by_regex(const char *input, const char *pattern);

// Count results of a r2 listing command using r2's native grep facility.
// Filtered counts are done locally because r2's `~` syntax is not a regex.
static int r2_grep_count(ServerState *ss, const char *cmd) {
	char *res = r2mcp_cmd_capturef (ss, NULL, "%s~?", cmd);
	int n = R_STR_ISEMPTY (res)? 0: atoi (r_str_trim_head_ro (res));
	free (res);
	if (n < 0) {
		n = 0;
	}
	return n;
}

static char *count_response(int n) {
	char *s = r_str_newf ("%d", n);
	char *resp = jsonrpc_tooltext_response (s);
	free (s);
	return resp;
}

static void pagination_params(ServerState *ss, RJson *tool_args, const char **cursor, int *page_size) {
	*cursor = tool_args? r_json_get_str (tool_args, "cursor"): NULL;
	*page_size = 0;
	if (tool_args) {
		rjson_get_int_param (ss, tool_args, "page_size", page_size);
	}
	if (*page_size <= 0) {
		*page_size = R2MCP_DEFAULT_PAGE_SIZE;
	}
	if (*page_size > R2MCP_MAX_PAGE_SIZE) {
		*page_size = R2MCP_MAX_PAGE_SIZE;
	}
}

static int list_line_count(const char *res) {
	return R_STR_ISEMPTY (res)? 0: r_str_char_count (res, '\n');
}

static char *filter_list_result(char *res, RJson *tool_args) {
	const char *filter = tool_args? r_json_get_str (tool_args, "filter"): NULL;
	if (R_STR_ISNOTEMPTY (filter)) {
		char *r = filter_lines_by_regex (res, filter);
		free (res);
		res = r;
	}
	return res;
}

static char *list_text_response(ServerState *ss, char *res, char *logs, RJson *tool_args) {
	res = filter_list_result (res, tool_args);
	if (tool_args && rjson_get_bool_flag (tool_args, "count")) {
		int n = list_line_count (res);
		free (res);
		free (logs);
		return count_response (n);
	}
	const char *filter = tool_args? r_json_get_str (tool_args, "filter"): NULL;
	if (R_STR_ISNOTEMPTY (filter) && R_STR_ISEMPTY (res)) {
		free (res);
		free (logs);
		return jsonrpc_tooltext_response ("No results matched the given filter.");
	}
	return tool_cmd_response_page (ss, res, logs, tool_args);
}

// Shared implementation for list_* tools that share the simple pattern
// "run a r2 listing command, optionally filter the output by regex, optionally
// return only a count, otherwise page the result". Returns a JSON-RPC response
// string (caller frees).
static char *list_cmd_response(ServerState *ss, RJson *tool_args, const char *cmd) {
	bool count_only = tool_args && rjson_get_bool_flag (tool_args, "count");
	const char *filter = tool_args? r_json_get_str (tool_args, "filter"): NULL;
	if (count_only && R_STR_ISEMPTY (filter)) {
		int n = r2_grep_count (ss, cmd);
		if (n >= 0) {
			return count_response (n);
		}
	}
	char *logs;
	char *res = r2mcp_cmd_capture (ss, cmd, &logs);
	return list_text_response (ss, res, logs, tool_args);
}

static char *tool_cmd_response(char *res) {
	char *response = jsonrpc_tooltext_response (res);
	free (res);
	return response;
}

static char *tool_cmd_response_page(ServerState *ss, char *res, char *logs, RJson *tool_args) {
	const char *cursor;
	int page_size;
	bool has_more = false;
	char *next_cursor = NULL;
	char *paginated;
	char *response;
	R2McpContentMode mode = ss? ss->content_mode: R2MCP_CONTENT_TEXT;
	pagination_params (ss, tool_args, &cursor, &page_size);
	char *json_buf = strdup (res? res: "");
	r_str_trim (json_buf);
	if (R_STR_ISNOTEMPTY (json_buf) && (*json_buf == '[' || *json_buf == '{')) {
		RJson *json = r_json_parse (json_buf);
		if (json) {
			paginated = paginate_json_value (json, cursor, page_size, &has_more, &next_cursor);
			r_json_free (json);
			free (json_buf);
			free (res);
			if (!paginated) {
				paginated = strdup ("");
			}
			response = jsonrpc_tool_response_paginated (paginated, paginated, mode, has_more, next_cursor, logs);
			free (logs);
			free (paginated);
			free (next_cursor);
			return response;
		}
	}
	free (json_buf);
	paginated = paginate_text_by_lines (res, cursor, page_size, &has_more, &next_cursor);
	free (res);
	if (!paginated) {
		paginated = strdup ("");
	}
	response = jsonrpc_tool_response_paginated (paginated, NULL, mode, has_more, next_cursor, logs);
	free (logs);
	free (paginated);
	free (next_cursor);
	return response;
}

// Mode-aware variant of tool_cmd_response, frees both inputs
static char *tool_mode_response(ServerState *ss, char *text, char *structured_json) {
	char *response = jsonrpc_tool_response (text, structured_json, ss->content_mode);
	free (text);
	free (structured_json);
	return response;
}

static char *tool_json_array_page(ServerState *ss, const RJson *json, const char *logs, RJson *tool_args,
		const char *key, char *(*format)(const RJson *, int, int)) {
	const RJson *array = json && json->type == R_JSON_OBJECT? r_json_get (json, key): json;
	char *response = NULL;
	if (array && array->type == R_JSON_ARRAY) {
		int total = rjson_child_count (array);
		int start = 0, end = total;
		if (tool_args) {
			const char *cursor;
			int page_size;
			pagination_params (ss, tool_args, &cursor, &page_size);
			start = pagination_start_from_cursor (cursor);
			end = R_MIN (start + page_size, total);
		}
		PJ *pj = pj_new ();
		if (json == array) {
			pj_o (pj);
			pj_k (pj, key);
			pj_append_rjson_array_page (pj, array, start, end);
			pj_end (pj);
		} else {
			pj_append_rjson_object_with_array_page (pj, json, array, start, end);
		}
		const char *structured = pj_string (pj);
		char *text = format && ss->content_mode == R2MCP_CONTENT_BOTH? format (array, start, end): NULL;
		bool more = end < total;
		char *next = more? r_str_newf ("%d", end): NULL;
		response = jsonrpc_tool_response_paginated (text? text: structured, structured, ss->content_mode, more, next, logs);
		free (next);
		free (text);
		pj_free (pj);
	}
	return response;
}

static char *tool_json_array_response(ServerState *ss, char *res, char *logs, RJson *tool_args,
		const char *key, char *(*format)(const RJson *, int, int)) {
	RJson *json = R_STR_ISEMPTY (res)? NULL: r_json_parse (res);
	char *response = tool_json_array_page (ss, json, logs, tool_args, key, format);
	r_json_free (json);
	free (res);
	free (logs);
	return response;
}

static inline const char *fx(ServerState *ss) {
	return ss->frida_mode? ":": "";
}

static inline ToolMode current_mode(const ServerState *ss) {
	ToolMode mode = 0;
	if (ss->readonly_mode) {
		mode |= TOOL_MODE_RO;
	} else {
		if (ss->http_mode) {
			mode |= TOOL_MODE_HTTP;
		}
		if (ss->frida_mode) {
			mode |= TOOL_MODE_FRIDA;
		}
		if (ss->minimode) {
			mode |= TOOL_MODE_MINI;
		}
		if (mode == 0) {
			mode = TOOL_MODE_NORMAL;
		}
	}
	if (ss->use_sessions) {
		mode |= TOOL_MODE_SESSIONS;
	}
	if (ss->enable_run_command_tool) {
		mode |= TOOL_MODE_EXEC;
	}
	return mode;
}

static bool tool_eligible(const ServerState *ss, const ToolSpec *t, ToolMode mode) {
	bool mode_match = (!(t->modes & TOOL_MODE_EXEC) || (mode & TOOL_MODE_EXEC))
		&& (t->modes & mode & ~TOOL_MODE_EXEC);
	bool included = !ss->enabled_tools || r_list_find (ss->enabled_tools, t->name, (RListComparator)strcmp);
	bool excluded = ss->disabled_tools && r_list_find (ss->disabled_tools, t->name, (RListComparator)strcmp);
	return mode_match && included && !excluded;
}

static bool tool_available(const ServerState *ss, const ToolSpec *t, ToolMode mode) {
	return tool_eligible (ss, t, mode)
		|| (ss->permissive_tools && (!(t->modes & TOOL_MODE_EXEC) || (mode & TOOL_MODE_EXEC)));
}

int tools_complete_dsl(RLineCompletion *completion, RLineBuffer *buf, RLinePromptType prompt_type, void *user) {
	(void)prompt_type;
	r_line_completion_clear (completion);
	if (buf->index != buf->length) {
		return 0;
	}
	const char *statement = strrchr (buf->data, ';');
	const char *prefix = r_str_trim_head_ro (statement? statement + 1: buf->data);
	if (strpbrk (prefix, " \t\r\n\v\f")) {
		return 0;
	}
	// The line editor replaces the word after the last space (or '@').
	const char *separator = strrchr (buf->data, ' ');
	if (!separator) {
		separator = strrchr (buf->data, '@');
	}
	const char *word = separator? separator + 1: buf->data;
	if (word > prefix) {
		return 0;
	}
	size_t room = sizeof (buf->data) - (prefix - buf->data);
	const ServerState *ss = user;
	ToolMode mode = current_mode (ss);
	if (!statement && word == prefix && sizeof ("quit") < room && r_str_startswith ("quit", prefix)) {
		r_line_completion_push (completion, "quit");
	}
	const ToolSpec *tool;
	for (tool = tool_specs; tool->name; tool++) {
		if (r_str_startswith (tool->name, prefix) && tool_available (ss, tool, mode)
				&& strlen (tool->name) + 1 < room) {
			char *match = r_str_newf ("%.*s%s", (int)(prefix - word), word, tool->name);
			if (match) {
				r_line_completion_push (completion, match);
				free (match);
			}
		}
	}
	return 0;
}

static ToolSpec *tool_spec_by_name(const char *name) {
	size_t i;
	if (!name) {
		return NULL;
	}
	for (i = 0; tool_specs[i].name; i++) {
		ToolSpec *t = &tool_specs[i];
		if (!strcmp (t->name, name)) {
			return t;
		}
	}
	return NULL;
}

typedef struct {
	char flag;
	ToolMode mode;
	const char *name;
	const char *selector;
	const char *description;
} ToolModeHelp;

static const ToolModeHelp tool_mode_help[] = {
	{ 'M', TOOL_MODE_MINI, "mini", "-m", "minimal local tool subset" },
	{ 'H', TOOL_MODE_HTTP, "http", "-u [url]", "remote r2 webserver client tools" },
	{ 'F', TOOL_MODE_FRIDA, "frida", "frida://", "Frida target/process tools" },
	{ 'R', TOOL_MODE_RO, "readonly", "-R", "non-mutating tools; overrides N/M/H/F selection" },
	{ 'S', TOOL_MODE_SESSIONS, "sessions", "-L", "session management tools; additive" },
	{ 'X', TOOL_MODE_EXEC, "exec", "-r", "permit run_* tools" },
	{ 'N', TOOL_MODE_NORMAL, "normal", "default", "standard local radare2 tools" },
	{ 0, 0, NULL, NULL, NULL }
};

static void tool_modes_string(int modes, char *buf, size_t len) {
	size_t p = 0;
	size_t i;
	if (!buf || len < 1) {
		return;
	}
	for (i = 0; tool_mode_help[i].flag && p + 1 < len; i++) {
		if (modes & tool_mode_help[i].mode) {
			buf[p++] = tool_mode_help[i].flag;
		}
	}
	buf[p] = '\0';
}

char *tools_build_catalog_json(const ServerState *ss, const char *cursor, int page_size) {
	int start_index = pagination_start_from_cursor (cursor);
	int end_index = start_index + page_size;
	int idx = 0;
	ToolMode mode = current_mode (ss);
	PJ *pj = pj_new ();
	pj_o (pj);
	pj_k (pj, "tools");
	pj_a (pj);
	size_t i;
	for (i = 0; tool_specs[i].name; i++) {
		ToolSpec *t = &tool_specs[i];
		if (!tool_eligible (ss, t, mode)) {
			continue;
		}
		if (idx >= start_index && idx < end_index) {
			pj_o (pj);
			pj_ks (pj, "name", t->name);
			pj_ks (pj, "description", t->description);
			pj_k (pj, "inputSchema");
			pj_raw (pj, t->schema_json);
			pj_end (pj);
		}
		idx++;
	}
	pj_end (pj);
	if (end_index < idx) {
		char next_cursor[32];
		snprintf (next_cursor, sizeof (next_cursor), "%d", end_index);
		pj_ks (pj, "nextCursor", next_cursor);
	}
	pj_end (pj);
	return pj_drain (pj);
}

void tools_print_mode_help(void) {
	size_t i;
	printf ("\nTool mode flags:\n");
	printf ("  The modes column uses these letters. Multiple letters mean a tool belongs to multiple modes.\n");
	for (i = 0; tool_mode_help[i].flag; i++) {
		const ToolModeHelp *mh = &tool_mode_help[i];
		printf ("  %c %-8s %-10s %s\n", mh->flag, mh->name, mh->selector, mh->description);
	}
	printf ("Use -e to include only named tools, -E to exclude named tools, and -p to permit bypassing tool availability checks\n");
}

void tools_print_table(const ServerState *ss) {
	RTable *table = r_table_new ("tools", NULL);
	if (!table) {
		R_LOG_ERROR ("Failed to allocate table");
		return;
	}
	RTableColumnType *s = r_table_type ("string");
	r_table_add_column (table, s, "name", 0);
	r_table_add_column (table, s, "modes", 0);
	r_table_add_column (table, s, "description", 0);

	ToolMode mode = current_mode (ss);
	for (size_t i = 0; tool_specs[i].name; i++) {
		ToolSpec *t = &tool_specs[i];
		if (!tool_eligible (ss, t, mode)) {
			continue;
		}
		char modes_buf[8];
		tool_modes_string (t->modes, modes_buf, sizeof (modes_buf));
		const char *desc = t->description? t->description: "";
		r_table_add_rowf (table, "sss", t->name, modes_buf, desc);
	}

	char *table_str = r_table_tostring (table);
	if (table_str) {
		printf ("%s\n", table_str);
		free (table_str);
	}
	r_table_free (table);
}

// Filter lines in `input` by `pattern` regex. Returns a newly allocated string.
static char *filter_lines_by_regex(const char *input, const char *pattern) {
	const char *src = input? input: "";
	if (!pattern || !*pattern) {
		return strdup (src);
	}
	RRegex rx;
	int re_flags = r_regex_flags ("e");
	if (r_regex_init (&rx, pattern, re_flags) != 0) {
		return strdup ("Invalid regex used in filter parameter, try a simpler expression");
	}
	RStrBuf *sb = r_strbuf_new ("");
	RList *lines = r_str_split_list (strdup (src), "\n", 0);
	RListIter *it;
	char *line;
	r_list_foreach (lines, it, line) {
		if (r_regex_exec (&rx, line, 0, 0, 0) == 0) {
			r_strbuf_appendf (sb, "%s\n", line);
		}
	}
	r_list_free (lines);
	r_regex_fini (&rx);
	return r_strbuf_drain (sb);
}

static char *filter_named_functions_only(const char *input) {
	const char *src = input? input: "";
	RStrBuf *sb = r_strbuf_new ("");
	RList *lines = r_str_split_list (strdup (src), "\n", 0);
	RListIter *it;
	char *line;
	r_list_foreach (lines, it, line) {
		const char *last_dot = r_str_lchr (line, '.');
		if (!last_dot || !last_dot[1] || !isdigit (last_dot[1])) {
			r_strbuf_appendf (sb, "%s\n", line);
		}
	}
	r_list_free (lines);
	return r_strbuf_drain (sb);
}

static char *tool_close_file(ServerState *ss, RJson *tool_args) {
	(void)tool_args;
	if (ss->http_mode) {
		return jsonrpc_tooltext_response ("In r2pipe mode we won't close the file.");
	}
	if (ss->rstate->core) {
		RCore *core = ss->rstate->core;
		bool was_sandboxed = r_sandbox_enable (false);
		if (was_sandboxed) {
			r_sandbox_disable (true);
		}
		free (r2mcp_cmd (ss, "o-*"));
		r_anal_purge (core->anal);
		r_flag_unset_all (core->flags);
		if (was_sandboxed) {
			r_sandbox_disable (false);
		}
		ss->rstate->file_opened = false;
		ss->rstate->current_baddr = UT64_MAX;
		ss->frida_mode = false;
		free (ss->rstate->current_file);
		ss->rstate->current_file = NULL;
		ss->rstate->analyze_level = -1;
	}
	return jsonrpc_tooltext_response ("File closed successfully.");
}

static char *tool_list_functions(ServerState *ss, RJson *tool_args) {
	if (ss->frida_mode) {
		return jsonrpc_tooltext_response ("In Frida mode we won't list functions. List exports or classes instead.");
	}
	bool only_named = rjson_get_bool_flag (tool_args, "only_named");
	bool count_only = rjson_get_bool_flag (tool_args, "count");

	const char *filter = r_json_get_str (tool_args, "filter");

	// Fast path for an unfiltered count. Filtered counts must use the same regex
	// path as filtered lists so their results cannot disagree.
	if (count_only && !only_named && R_STR_ISEMPTY (filter)) {
		char *cnt = r2mcp_cmd_capture (ss, "aflc", NULL);
		int n = R_STR_ISEMPTY (cnt)? 0: atoi (r_str_trim_head_ro (cnt));
		free (cnt);
		if (n == 0) {
			// nothing yet, try implicit analysis once
			free (r2mcp_cmd_capture (ss, "aaa", NULL));
			int implicit_level = ss->ignore_analysis_level ? 0 : 2;
			if (implicit_level > ss->rstate->analyze_level) {
				ss->rstate->analyze_level = implicit_level;
			}
			cnt = r2mcp_cmd_capture (ss, "aflc", NULL);
			n = R_STR_ISEMPTY (cnt)? 0: atoi (r_str_trim_head_ro (cnt));
			free (cnt);
		}
		if (n < 0) {
			n = 0;
		}
		return count_response (n);
	}

	// Acquire additional parameters `start` and `max_length`.
	int start = 0;
	int max_length = 50;
	rjson_get_int_param (ss, tool_args, "start", &start);
	rjson_get_int_param (ss, tool_args, "max_length", &max_length);

	char *logs;
	char *res = r2mcp_cmd_capture (ss, "afl,addr/cols/name", &logs);
	r_str_trim (res);
	if (R_STR_ISEMPTY (res)) {
		free (res);
		free (r2mcp_cmd_capture (ss, "aaa", NULL));
		int implicit_level = ss->ignore_analysis_level ? 0 : 2;
		if (implicit_level > ss->rstate->analyze_level) {
			ss->rstate->analyze_level = implicit_level;
		}
		free (logs);
		res = r2mcp_cmd_capture (ss, "afl,addr/cols/name", &logs);
		r_str_trim (res);
		if (R_STR_ISEMPTY (res)) {
			free (res);
			if (count_only) {
				free (logs);
				return count_response (0);
			}
			char *err = strdup ("No functions found after running analysis (aaa). The binary may have no recognizable code, try analyze with a higher level (3 or 4) or inspect entrypoints/imports.");
			return tool_cmd_response (r2mcp_cmd_text (err, logs));
		}
	}
	// Apply filtering if only_named is true
	if (only_named && R_STR_ISNOTEMPTY (res)) {
		char *filtered = filter_named_functions_only (res);
		if (filtered) {
			free (res);
			res = filtered;
		}
	}
	// Apply regex filter if provided
	if (R_STR_ISNOTEMPTY (filter) && R_STR_ISNOTEMPTY (res)) {
		char *r = filter_lines_by_regex (res, filter);
		free (res);
		res = r;
	}
	r_str_trim (res);
	if (R_STR_ISEMPTY (res)) {
		free (res);
		if (count_only) {
			free (logs);
			return count_response (0);
		}
		const char *msg;
		if (R_STR_ISNOTEMPTY (filter) || only_named) {
			msg = "No functions matched the given filter.";
		} else {
			msg = "No functions found. Run analyze first.";
		}
		free (logs);
		return jsonrpc_tooltext_response (msg);
	}
	if (count_only) {
		int header_lines = R_STR_ISNOTEMPTY (filter)? 0: 2;
		int n = r_str_char_count (res, '\n') + 1 - header_lines;
		if (n < 0) {
			n = 0;
		}
		free (res);
		free (logs);
		return count_response (n);
	}
	// Regex filtering removes the table headers, so only skip them when the
	// unfiltered table is being paginated.
	int header_lines = R_STR_ISNOTEMPTY (filter)? 0: 2;
	int total_lines = r_str_char_count (res, '\n') + 1 - header_lines;
	int page_size = (max_length < 1)? total_lines: max_length;
	char cursor_buf[32];
	snprintf (cursor_buf, sizeof (cursor_buf), "%d", start + header_lines);
	char *next_cursor = NULL;
	bool has_more = false;
	char *paginated = paginate_text_by_lines (res, cursor_buf, page_size, &has_more, &next_cursor);
	free (res);
	free (next_cursor);
	return tool_cmd_response (r2mcp_cmd_text (paginated, logs));
}

static char *tool_list_files(ServerState *ss, RJson *tool_args) {
	const char *path;
	if (!validate_required_string_param (tool_args, "path", &path)) {
		return jsonrpc_error_missing_param ("path");
	}

	const char *err = r2mcp_sandbox_check (ss, path);
	if (err) {
		return jsonrpc_error_response (-32603, err, NULL, NULL);
	}

	// 'ls quotes the path so r2 grep modifiers can't be appended; we filter
	// and count locally instead.
	char *cmd = r_str_newf ("'ls -q %s", path);
	char *logs;
	char *res = r2mcp_cmd_capture (ss, cmd, &logs);
	free (cmd);
	return list_text_response (ss, res, logs, tool_args);
}

static char *tool_list_classes(ServerState *ss, RJson *tool_args) {
	return list_cmd_response (ss, tool_args, ss->frida_mode? ":ic": "icqq");
}

static char *tool_list_methods(ServerState *ss, RJson *tool_args) {
	const char *classname;
	if (!validate_required_string_param (tool_args, "classname", &classname)) {
		return jsonrpc_error_missing_param ("classname");
	}
	// The quote/colon prefixes quote the rest of the line, so r2 grep modifiers
	// can't be appended. Count and filter locally.
	char *logs;
	char *res = r2mcp_cmd_capturef (ss, &logs, "'%sic %s", fx (ss), classname);
	return list_text_response (ss, res, logs, tool_args);
}

static char *tool_list_decompilers(ServerState *ss, RJson *tool_args) {
	(void)tool_args;
	return tool_cmd_response (r2mcp_cmd (ss, "e cmd.pdc=?"));
}

static char *tool_list_functions_tree(ServerState *ss, RJson *tool_args) {
	return list_cmd_response (ss, tool_args, "aflmu");
}

static char *tool_list_imports(ServerState *ss, RJson *tool_args) {
	return list_cmd_response (ss, tool_args, ss->frida_mode? ":ii": "iiq");
}

static char *tool_list_exports(ServerState *ss, RJson *tool_args) {
	return list_cmd_response (ss, tool_args, ss->frida_mode? ":iE": "iEq");
}

static char *tool_list_sections(ServerState *ss, RJson *tool_args) {
	return list_cmd_response (ss, tool_args, ss->frida_mode? ":iS": "iS;iSS");
}

static char *tool_list_memory_maps(ServerState *ss, RJson *tool_args) {
	return list_cmd_response (ss, tool_args, ss->frida_mode? ":dm": "dm");
}

static char *tool_show_info(ServerState *ss, RJson *tool_args) {
	(void)tool_args;
	return tool_cmd_response (r2mcp_cmd (ss, ss->frida_mode? ":i": "i;iH"));
}

static char *function_info(ServerState *ss, const RJson *address, ut64 addr, const char *cmd, char **logs) {
	return address? r2mcp_cmd_capturef (ss, logs, "'@0x%" PFMT64x "'%s", addr, cmd): r2mcp_cmd_capture (ss, cmd, logs);
}

static char *function_info_text(ServerState *ss, const RJson *address, ut64 addr) {
	char *logs;
	char *res = function_info (ss, address, addr, "afi", &logs);
	return r2mcp_cmd_text (res, logs);
}

static char *tool_show_function_details(ServerState *ss, RJson *tool_args) {
	const RJson *address = r_json_get (tool_args, "address");
	ut64 addr = 0;
	if (address && !validate_address_param (ss, tool_args, "address", &addr)) {
		return jsonrpc_error_numeric_param ("address");
	}
	if (ss->content_mode == R2MCP_CONTENT_TEXT) {
		return tool_cmd_response (function_info_text (ss, address, addr));
	}
	char *res = function_info (ss, address, addr, "afiJ", NULL);
	RJson *data = R_STR_ISEMPTY (res)? NULL: r_json_parse (res);
	if (!data || (data->type != R_JSON_ARRAY && data->type != R_JSON_OBJECT && data->type != R_JSON_NULL)) {
		r_json_free (data);
		free (res);
		res = function_info (ss, address, addr, "afij", NULL);
		data = R_STR_ISEMPTY (res)? NULL: r_json_parse (res);
		if (!data || data->type != R_JSON_ARRAY) {
			r_json_free (data);
			free (res);
			return tool_cmd_response (function_info_text (ss, address, addr));
		}
	}
	PJ *pj = pj_new ();
	pj_o (pj);
	pj_k (pj, "functions");
	if (data->type == R_JSON_ARRAY) {
		pj_append_rjson_value (pj, data);
	} else {
		pj_a (pj);
		if (data->type == R_JSON_OBJECT) {
			pj_append_rjson_value (pj, data);
		}
		pj_end (pj);
	}
	pj_end (pj);
	r_json_free (data);
	free (res);
	char *json = pj_drain (pj);
	char *human = ss->content_mode == R2MCP_CONTENT_BOTH? function_info_text (ss, address, addr): strdup (json);
	return tool_mode_response (ss, human, json);
}

static char *tool_show_function_graph(ServerState *ss, RJson *tool_args) {
	ut64 address;
	if (!validate_address_param (ss, tool_args, "address", &address)) {
		return jsonrpc_error_numeric_param ("address");
	}
	bool instructions = rjson_get_bool_flag (tool_args, "instructions");
	char *logs;
	char *res = r2mcp_cmd_capturef (ss, &logs, "%s @ 0x%"PFMT64x, instructions? "agfj": "afbj", address);
	RJson *graph = R_STR_ISEMPTY (res)? NULL: r_json_parse (res);
	const RJson *json = instructions && graph && graph->type == R_JSON_ARRAY? r_json_item (graph, 0): graph;
	char *response = tool_json_array_page (ss, json, logs, tool_args, "blocks", NULL);
	if (!response) {
		const char *empty = "{\"blocks\":[]}";
		response = jsonrpc_tool_response_paginated (empty, empty, ss->content_mode, false, NULL, logs);
	}
	r_json_free (graph);
	free (res);
	free (logs);
	return response;
}

static char *tool_get_current_address(ServerState *ss, RJson *tool_args) {
	(void)tool_args;
	return tool_cmd_response (r2mcp_cmd (ss, "s;fd"));
}

static char *tool_list_symbols(ServerState *ss, RJson *tool_args) {
	return list_cmd_response (ss, tool_args, ss->frida_mode? ":is": "isq~!func.,!imp.");
}

static char *tool_list_entrypoints(ServerState *ss, RJson *tool_args) {
	(void)tool_args;
	return tool_cmd_response (r2mcp_cmd (ss, ss->frida_mode? ":ie": "ies"));
}

static char *tool_list_libraries(ServerState *ss, RJson *tool_args) {
	return list_cmd_response (ss, tool_args, ss->frida_mode? ":il": "ilq");
}

static char *tool_calculate(ServerState *ss, RJson *tool_args) {
	const char *expression;
	if (!validate_required_string_param (tool_args, "expression", &expression)) {
		return jsonrpc_error_missing_param ("expression");
	}
	if (!ss->rstate->core || !ss->rstate->core->num) {
		return jsonrpc_error_response (-32611, "Core or number parser unavailable (open a file first)", NULL, NULL);
	}
	RCore *core = ss->rstate->core;
	ut64 calc_result = r_num_math (core->num, expression);
	char *numstr = r_str_newf ("0x%" PFMT64x, (ut64)calc_result);
	char *resp = jsonrpc_tooltext_response (numstr);
	free (numstr);
	return resp;
}

static char *tool_set_comment(ServerState *ss, RJson *tool_args) {
	ut64 address;
	const char *message;
	if (!validate_address_param (ss, tool_args, "address", &address) ||
		!validate_required_string_param (tool_args, "message", &message)) {
		return jsonrpc_error_missing_param ("address and message");
	}

	free (r2mcp_cmdf (ss, "'@0x%"PFMT64x"'CC %s", address, message));
	return jsonrpc_tooltext_response ("ok");
}

static char *tool_set_function_prototype(ServerState *ss, RJson *tool_args) {
	ut64 address;
	const char *prototype;
	if (!validate_address_param (ss, tool_args, "address", &address) ||
		!validate_required_string_param (tool_args, "prototype", &prototype)) {
		return jsonrpc_error_missing_param ("address and prototype");
	}
	free (r2mcp_cmdf (ss, "'@0x%"PFMT64x"'afs %s", address, prototype));
	return jsonrpc_tooltext_response ("ok");
}

static char *tool_get_function_prototype(ServerState *ss, RJson *tool_args) {
	ut64 address;
	if (!validate_address_param (ss, tool_args, "address", &address)) {
		return jsonrpc_error_numeric_param ("address");
	}
	return tool_cmd_response (r2mcp_cmdf (ss, "'@0x%"PFMT64x"'afs", address));
}

static char *tool_list_strings(ServerState *ss, RJson *tool_args) {
	const char *strings_cmd = ss->frida_mode? ":iz": "izqq";
	return list_cmd_response (ss, tool_args, strings_cmd);
}

static char *tool_list_all_strings(ServerState *ss, RJson *tool_args) {
	return list_cmd_response (ss, tool_args, "izzzqq");
}

static char *tool_analyze(ServerState *ss, RJson *tool_args) {
	if (ss->frida_mode) {
		return jsonrpc_tooltext_response ("Analysis is not available in frida mode. Use list_functions to see exports or run_command with r2frida commands.");
	}
	int level = 0;
	rjson_get_int_param (ss, tool_args, "level", &level);
	const RJson *timeout_json = r_json_get (tool_args, "timeout_seconds");
	int timeout_seconds = R2MCP_ANALYZE_TIMEOUT_UNSET;
	if (timeout_json) {
		rjson_get_int_param (ss, tool_args, "timeout_seconds", &timeout_seconds);
		if (timeout_seconds < 0) {
			timeout_seconds = 0;
		}
	}
	int effective_level = ss->ignore_analysis_level ? 0 : level;
	int prev_level = ss->rstate->analyze_level;
	int func_count_before = r2_function_count (ss);
	if (func_count_before > 0 && prev_level >= effective_level) {
		char *text;
		if (prev_level == effective_level) {
			text = r_str_newf ("File was already analyzed at level %d. Found %d functions. Re-analysis skipped.", effective_level, func_count_before);
		} else {
			text = r_str_newf ("File was already analyzed at level %d (>= requested level %d). Found %d functions. Re-analysis skipped.", prev_level, effective_level, func_count_before);
		}
		char *response = jsonrpc_tooltext_response (text);
		free (text);
		return response;
	}
	char *err = r2_analyze (ss, level, timeout_seconds);
	char *cmd_result = r2mcp_cmd_capture (ss, "aflc", NULL);
	bool timed_out = timeout_json && R_STR_ISNOTEMPTY (err) && r_str_casestr (err, "timeout");
	char *text;
	if (timed_out) {
		text = r_str_newf ("Analysis stopped after %d second%s at level %d.\nFound %d functions so far.",
			timeout_seconds,
			timeout_seconds == 1? "": "s",
			level,
			atoi (cmd_result));
	} else {
		text = r_str_newf ("Analysis completed with level %d.\nFound %d functions.", level, atoi (cmd_result));
	}
	free (cmd_result);
	return tool_cmd_response (r2mcp_cmd_text (text, err));
}

static char *disassembly_text(const RJson *ops, int start, int end) {
	RStrBuf *text = r_strbuf_new ("");
	int i;
	const RJson *op = r_json_item (ops, start);
	for (i = start; op && i < end; op = op->next, i++) {
		if (op->type == R_JSON_OBJECT) {
			const RJson *addr = r_json_get (op, "addr");
			ut64 address = addr && addr->type == R_JSON_INTEGER? addr->num.u_value: (ut64)r_json_get_num (op, "offset");
			const char *bytes = r_json_get_str (op, "bytes");
			const char *disasm = r_json_get_str (op, "disasm");
			r_strbuf_appendf (text, "0x%08"PFMT64x"  %-32s  %s\n", address, r_str_get (bytes), disasm? disasm: "invalid");
		}
	}
	return r_strbuf_drain (text);
}

static char *disassemble_json(ServerState *ss, ut64 address, int count, RJson *function_args) {
	if (!r2mcp_content_wants_json (ss->content_mode)) {
		return NULL;
	}
	char *logs;
	char *res = function_args? r2mcp_cmd_capturef (ss, &logs, "pdfj @e:scr.limit=0 @ 0x%"PFMT64x, address):
		r2mcp_cmd_capturef (ss, &logs, "pdj %d @e:scr.limit=0 @ 0x%"PFMT64x, count, address);
	return tool_json_array_response (ss, res, logs, function_args, "ops", disassembly_text);
}

static char *tool_disassemble(ServerState *ss, RJson *tool_args) {
	ut64 address;
	if (!validate_address_param (ss, tool_args, "address", &address)) {
		return jsonrpc_error_numeric_param ("address");
	}

	int num_instructions = 10;
	rjson_get_int_param (ss, tool_args, "num_instructions", &num_instructions);

	if (!rjson_get_bool_flag (tool_args, "bytes")) {
		return tool_cmd_response (r2mcp_cmdf (ss, "'@0x%"PFMT64x"'pd %d", address, num_instructions));
	}
	char *response = disassemble_json (ss, address, num_instructions, NULL);
	return response? response: tool_cmd_response (r2mcp_cmdf (ss,
		"pd %d @e:asm.bytes=true,asm.nbytes=16,scr.limit=0 @ 0x%"PFMT64x, num_instructions, address));
}

// Resolve a user-supplied decompiler name to a registered `cmd.pdc` command.
// Names are matched as complete entries, not substrings, so "pd", "c" or an
// empty string can no longer select an arbitrary command. `pd:` aliases are
// normalized to whichever spelling the installed plugin advertises.
static const char *decompiler_command(const char *name, const char *available) {
	const char *cmd = name;
	if (r_str_cmp_list ("ghidra,r2ghidra,pdg,pd:g", name, ',')) {
		cmd = r_str_cmp_list (available, "pd:g", '\n')? "pd:g": "pdg";
	} else if (r_str_cmp_list ("r2dec,pdd,pd:d", name, ',')) {
		cmd = r_str_cmp_list (available, "pd:d", '\n')? "pd:d": "pdd";
	}
	if (R_STR_ISEMPTY (cmd) || !r_str_cmp_list (available, cmd, '\n')) {
		return NULL;
	}
	return !strcmp (cmd, "decai")? "decai -d": cmd;
}

static char *tool_use_decompiler(ServerState *ss, RJson *tool_args) {
	const char *name;
	if (!validate_required_string_param (tool_args, "name", &name) || R_STR_ISEMPTY (name)) {
		return jsonrpc_error_missing_param ("name");
	}
	char *available = r2mcp_cmd_capture (ss, "e cmd.pdc=?", NULL);
	const char *cmd = decompiler_command (name, available);
	if (cmd) {
		free (r2mcp_cmdf (ss, "-e cmd.pdc=%s", cmd));
	}
	free (available);
	return jsonrpc_tooltext_response (cmd? "ok": "Unknown or unavailable decompiler");
}

static char *tool_xrefs_to(ServerState *ss, RJson *tool_args) {
	ut64 address;
	if (!validate_address_param (ss, tool_args, "address", &address)) {
		return jsonrpc_error_numeric_param ("address");
	}
	return tool_cmd_response (r2mcp_cmdf (ss, "'@0x%"PFMT64x"'axt", address));
}

static char *tool_xrefs_from(ServerState *ss, RJson *tool_args) {
	ut64 address;
	if (!validate_address_param (ss, tool_args, "address", &address)) {
		return jsonrpc_error_numeric_param ("address");
	}
	// axf covers the instruction at the address, axff its whole function
	bool whole_function = rjson_get_bool_flag (tool_args, "function");
	const char *cmd = whole_function? "axff": "axf";
	char *logs;
	// The output is paginated here, so scr.limit must not truncate it first
	if (ss->content_mode != R2MCP_CONTENT_TEXT) {
		char *res = r2mcp_cmd_capturef (ss, &logs, "%sj @e:scr.limit=0 @ 0x%"PFMT64x, cmd, address);
		char *response = tool_json_array_response (ss, res, logs, tool_args, "xrefs", NULL);
		if (response) {
			return response;
		}
	}
	char *res = r2mcp_cmd_capturef (ss, &logs, "%s @e:scr.limit=0 @ 0x%"PFMT64x, cmd, address);
	if (R_STR_ISEMPTY (r_str_trim_head_ro (res))) {
		free (res);
		if (whole_function) {
			res = r_str_newf ("No references from the function at 0x%"PFMT64x, address);
		} else {
			res = r_str_newf ("No references from the instruction at 0x%"PFMT64x". Set function=true to list the references of its whole function.", address);
		}
		return tool_cmd_response (r2mcp_cmd_text (res, logs));
	}
	return tool_cmd_response_page (ss, res, logs, tool_args);
}

static char *tool_disassemble_function(ServerState *ss, RJson *tool_args) {
	ut64 address;
	if (!validate_address_param (ss, tool_args, "address", &address)) {
		return jsonrpc_error_numeric_param ("address");
	}
	bool bytes = rjson_get_bool_flag (tool_args, "bytes");
	if (bytes) {
		char *response = disassemble_json (ss, address, 0, tool_args);
		if (response) {
			return response;
		}
	}
	char *logs;
	char *res = r2mcp_cmd_capturef (ss, &logs, "pdf @e:scr.limit=0%s @ 0x%"PFMT64x,
		bytes? ",asm.bytes=true,asm.nbytes=16": "", address);
	return tool_cmd_response_page (ss, res, logs, tool_args);
}

static char *tool_rename_flag(ServerState *ss, RJson *tool_args) {
	ut64 address;
	const char *name, *new_name;
	if (!validate_address_param (ss, tool_args, "address", &address) ||
		!validate_required_string_param (tool_args, "name", &name) ||
		!validate_required_string_param (tool_args, "new_name", &new_name)) {
		return jsonrpc_error_missing_param ("address, name, and new_name");
	}
	char *remove_res = r2mcp_cmdf (ss, "'@0x%"PFMT64x"'fr %s %s", address, name, new_name);
	if (R_STR_ISNOTEMPTY (remove_res)) {
		return tool_cmd_response (remove_res);
	}
	free (remove_res);
	return jsonrpc_tooltext_response ("ok");
}

static char *tool_rename_function(ServerState *ss, RJson *tool_args) {
	ut64 address;
	const char *name;
	if (!validate_address_param (ss, tool_args, "address", &address) ||
		!validate_required_string_param (tool_args, "name", &name)) {
		return jsonrpc_error_missing_param ("address and name");
	}
	free (r2mcp_cmdf (ss, "'@0x%"PFMT64x"'afn %s", address, name));
	return jsonrpc_tooltext_response ("ok");
}

static char *tool_decompile_function(ServerState *ss, RJson *tool_args) {
	ut64 address;
	if (!validate_address_param (ss, tool_args, "address", &address)) {
		return jsonrpc_error_numeric_param ("address");
	}
	// Keep execution delegated to `pdc`: radare2's dispatcher routes it through
	// cmd.pdc and applies asm.addr.relto / asm.addr.base semantics around it.
	char *logs;
	char *res = r2mcp_cmd_capturef (ss, &logs, "'@0x%"PFMT64x"'pdc", address);
	return tool_cmd_response_page (ss, res, logs, tool_args);
}

static char *tool_get_pid(ServerState *ss, RJson *tool_args) {
	(void)tool_args;
	return tool_cmd_response (r2mcp_cmdf (ss, "%sdp", fx (ss)));
}

static char *tool_list_threads(ServerState *ss, RJson *tool_args) {
	const char *cmd = ss->frida_mode? ":dpt": "dpt";
	return list_cmd_response (ss, tool_args, cmd);
}

static char *tool_dump_registers(ServerState *ss, RJson *tool_args) {
	const RJson *thread_id_json = r_json_get (tool_args, "thread_id");
	if (thread_id_json) {
		int thread_id;
		if (!rjson_get_int_param (ss, tool_args, "thread_id", &thread_id)) {
			return jsonrpc_error_response (-32602, "'thread_id' must be a number", NULL, NULL);
		}
		return tool_cmd_response (r2mcp_cmdf (ss, "%sdr %d", fx (ss), thread_id));
	}
	return tool_cmd_response (r2mcp_cmdf (ss, "%sdr", fx (ss)));
}

static char *tool_hexdump(ServerState *ss, RJson *tool_args) {
	ut64 address;
	if (!validate_address_param (ss, tool_args, "address", &address)) {
		return jsonrpc_error_numeric_param ("address");
	}
	const char *size = r_json_get_str (tool_args, "size");
	if (R_STR_ISNOTEMPTY (size)) {
		int length;
		if (!rjson_get_int_param (ss, tool_args, "size", &length) || length <= 0) {
			return jsonrpc_error_response (-32602, "Invalid parameter 'size': expected a positive byte count", NULL, NULL);
		}
		return tool_cmd_response (r2mcp_cmdf (ss, "'@0x%"PFMT64x"'px %d", address, length));
	}
	return tool_cmd_response (r2mcp_cmdf (ss, "'@0x%"PFMT64x"'px", address));
}

static char *tool_memory_map_here(ServerState *ss, RJson *tool_args) {
	(void)tool_args;
	return tool_cmd_response (r2mcp_cmdf (ss, "%sdm.", fx (ss)));
}

static char *tool_list_heap_allocations(ServerState *ss, RJson *tool_args) {
	const char *cmd = ss->frida_mode? ":dmh": "dmh";
	return list_cmd_response (ss, tool_args, cmd);
}

static char *tool_alloc_memory(ServerState *ss, RJson *tool_args) {
	const char *string_value = r_json_get_str (tool_args, "string");
	if (R_STR_ISNOTEMPTY (string_value)) {
		return tool_cmd_response (r2mcp_cmdf (ss, "':dmas %s", string_value));
	}
	int size = 0;
	if (!rjson_get_int_param (ss, tool_args, "size", &size) || size <= 0) {
		return jsonrpc_error_response (-32602, "Provide either 'size' (number of bytes) or 'string' to allocate", NULL, NULL);
	}
	return tool_cmd_response (r2mcp_cmdf (ss, ":dma %d", size));
}

static char *tool_change_memory_protection(ServerState *ss, RJson *tool_args) {
	ut64 address;
	if (!validate_address_param (ss, tool_args, "address", &address)) {
		return jsonrpc_error_numeric_param ("address");
	}
	int size = 0;
	if (!rjson_get_int_param (ss, tool_args, "size", &size) || size <= 0) {
		return jsonrpc_error_response (-32602, "Invalid parameter 'size': expected a positive byte count", NULL, NULL);
	}
	const char *protection = r_json_get_str (tool_args, "protection");
	if (!protection || strlen (protection) != 3
		|| (protection[0] != 'r' && protection[0] != '-')
		|| (protection[1] != 'w' && protection[1] != '-')
		|| (protection[2] != 'x' && protection[2] != '-')) {
		return jsonrpc_error_response (-32602, "Invalid parameter 'protection': expected rwx permissions (e.g. r-x or rw-)", NULL, NULL);
	}
	return tool_cmd_response (r2mcp_cmdf (ss, ":dmp 0x%"PFMT64x" %d %s", address, size, protection));
}

static char *tool_search(ServerState *ss, RJson *tool_args) {
	const char *query;
	if (!validate_required_string_param (tool_args, "query", &query)) {
		return jsonrpc_error_missing_param ("query");
	}
	const char *type = r_json_get_str (tool_args, "type");
	if (R_STR_ISEMPTY (type)) {
		type = "string";
	}
	// r_core_cmd_str runs any command line holding a > without capturing its
	// output, so the search would come back empty. In HTTP mode the command
	// is forwarded as is and the remote r2 decides.
	if (!ss->http_mode && strcmp (type, "value") && strchr (query, '>')) {
		return jsonrpc_error_response (-32602, "Invalid parameter 'query': '>' is not allowed, write it as \\x3e in a string search", NULL, NULL);
	}
	if (!strcmp (type, "hex")) {
		return tool_cmd_response (r2mcp_cmdf (ss, "'%s/x %s", fx (ss), query));
	}
	if (!strcmp (type, "wide")) {
		return tool_cmd_response (r2mcp_cmdf (ss, "'%s/w %s", fx (ss), query));
	}
	if (!strcmp (type, "value")) {
		ut64 value;
		if (!parse_math_expression (tool_num (ss), query, &value)) {
			return jsonrpc_error_numeric_param ("query");
		}
		int value_size = 4;
		if (r_json_get (tool_args, "value_size")
			&& (!rjson_get_int_param (ss, tool_args, "value_size", &value_size)
				|| (value_size != 1 && value_size != 2 && value_size != 4 && value_size != 8))) {
			return jsonrpc_error_response (-32602, "Invalid parameter 'value_size': expected 1, 2, 4, or 8", NULL, NULL);
		}
		return tool_cmd_response (r2mcp_cmdf (ss, "'%s/v%d 0x%"PFMT64x, fx (ss), value_size, value));
	}
	// default: string search
	return tool_cmd_response (r2mcp_cmdf (ss, "'%s/ %s", fx (ss), query));
}

// Gadgets are listed as "pop rdi; ret;" but r2 filters them with "pop rdi;ret".
// /g replaces ,, with ; before splitting the instructions. Validate and pass
// the same normalized string, or a regex like [,,] would bypass validation.
// Returns NULL when regex is set and one of the instructions does not compile.
static char *gadget_filter (const char *query, bool regex) {
	RStrBuf *sb = r_strbuf_new ("");
	char *normalized = r_str_new (query);
	normalized = r_str_replace (normalized, ",,", ";", true);
	RList *parts = r_str_split_duplist (normalized, ";", true);
	RListIter *it;
	const char *part;
	bool valid = true;
	r_list_foreach (parts, it, part) {
		if (R_STR_ISEMPTY (part)) {
			continue;
		}
		if (regex) {
			// r2 compiles each instruction with these flags, once per candidate
			RRegex *rx = r_regex_new (part, "e");
			if (!rx) {
				valid = false;
				break;
			}
			r_regex_free (rx);
		}
		r_strbuf_appendf (sb, "%s%s", r_strbuf_is_empty (sb)? " ": ";", part);
	}
	r_list_free (parts);
	free (normalized);
	if (!valid) {
		r_strbuf_free (sb);
		return NULL;
	}
	return r_strbuf_drain (sb);
}

static const char *gadget_kind_from_string (const char *type) {
	static const struct { const char *name; const char *flag; } kinds[] = {
		{ "any", "" }, { "ret", "R" }, { "call", "C" }, { "jmp", "J" },
	};
	size_t i;
	if (R_STR_ISEMPTY (type)) {
		return "";
	}
	for (i = 0; i < R_ARRAY_SIZE (kinds); i++) {
		if (!strcmp (type, kinds[i].name)) {
			return kinds[i].flag;
		}
	}
	return NULL;
}

static char *tool_search_gadgets(ServerState *ss, RJson *tool_args) {
	const char *query = r_json_get_str (tool_args, "query");
	const char *kind = gadget_kind_from_string (r_json_get_str (tool_args, "type"));
	if (!kind) {
		return jsonrpc_error_response (-32602, "Invalid parameter 'type': expected any, ret, call, or jmp", NULL, NULL);
	}
	if (!query) {
		query = "";
	}
	// The query ends the command line, see the comment on the command below
	if (!r_str_is_printable (query) || strchr (query, '>')) {
		return jsonrpc_error_response (-32602, "Invalid parameter 'query': control characters and '>' are not allowed", NULL, NULL);
	}
	if (ss->http_mode) {
		return jsonrpc_error_response (-32603, "search_gadgets is not supported in HTTP mode", NULL, NULL);
	}
	const bool regex = rjson_get_bool_flag (tool_args, "regex");
	char *filter = gadget_filter (query, regex);
	if (!filter) {
		return jsonrpc_error_response (-32602, "Invalid parameter 'query': not a valid regular expression", NULL, NULL);
	}
	const char *cursor;
	int page_size;
	pagination_params (ss, tool_args, &cursor, &page_size);
	const bool json = ss->content_mode != R2MCP_CONTENT_TEXT;
	RCore *core = ss->rstate->core;
	// Bare /g replays the user's gadget cache; explicit type searches do not.
	if (!*kind && sdb_ns (core->sdb, "gadget_sdb", false)) {
		free (filter);
		return jsonrpc_error_response (-32603, "search_gadgets cannot search with an existing gadget_sdb cache; use a new session or specify type=ret, call, or jmp", NULL, NULL);
	}
	// Search executable maps; /g decodes the map again on every page.
	RConfigHold *hold = r_config_hold_new (core->config);
	r_config_hold (hold, "search.in", "search.maxhits", "scr.limit", "gadget.sdb", NULL);
	r_config_set (core->config, "search.in", "io.maps.x");
	r_config_set_i (core->config, "search.maxhits", (ut64)pagination_start_from_cursor (cursor) + page_size + 1);
	r_config_set_i (core->config, "scr.limit", 0);
	r_config_set_b (core->config, "gadget.sdb", false);
	// ' runs the line verbatim; newlines and '>' are rejected above.
	char *logs;
	char *res = r2mcp_cmd_capturef (ss, json? NULL: &logs, "'/g%s%s%s%s", kind, regex? "/": "", json? "j": "q", filter);
	r_config_hold_restore (hold);
	r_config_hold_free (hold);
	free (filter);
	r_str_trim (res);
	if (!json) {
		if (R_STR_ISEMPTY (res) && !logs) {
			free (res);
			return jsonrpc_tooltext_response ("No gadgets found.");
		}
		return tool_cmd_response_page (ss, res, logs, tool_args);
	}
	if (*res != '[') {
		// not the array /gj prints, most likely an error message
		char *message = r_str_newf ("search_gadgets failed: %s", R_STR_ISEMPTY (res)? "no output": res);
		char *response = jsonrpc_error_response (-32603, message, NULL, NULL);
		free (message);
		free (res);
		return response;
	}
	char *gadgets = r_str_newf ("{\"gadgets\":%s}", res);
	free (res);
	return tool_cmd_response_page (ss, gadgets, NULL, tool_args);
}

static char *tool_lookup_address(ServerState *ss, RJson *tool_args) {
	ut64 address;
	if (!validate_address_param (ss, tool_args, "address", &address)) {
		return jsonrpc_error_numeric_param ("address");
	}
	return tool_cmd_response (r2mcp_cmdf (ss, "'%sfd 0x%"PFMT64x, fx (ss), address));
}

static char *tool_lookup_export(ServerState *ss, RJson *tool_args) {
	const char *name;
	if (!validate_required_string_param (tool_args, "name", &name)) {
		return jsonrpc_error_missing_param ("name");
	}
	if (ss->frida_mode) {
		return tool_cmd_response (r2mcp_cmdf (ss, "':iaE %s", name));
	}
	char *logs;
	char *res = r2mcp_cmd_capture (ss, "'iEj", &logs);
	RJson *exports = r_json_parse (res);
	if (!exports || exports->type != R_JSON_ARRAY) {
		r_json_free (exports);
		return tool_cmd_response (r2mcp_cmd_text (res, logs));
	}
	free (res);
	char *address = NULL;
	const RJson *entry;
	for (entry = exports->children.first; entry; entry = entry->next) {
		const char *symbol_name = r_json_get_str (entry, "name");
		const char *real_name = r_json_get_str (entry, "realname");
		const RJson *vaddr = r_json_get (entry, "vaddr");
		if (vaddr && vaddr->type == R_JSON_INTEGER
			&& ((symbol_name && !strcmp (symbol_name, name)) || (real_name && !strcmp (real_name, name)))) {
			address = r_str_newf ("0x%"PFMT64x, vaddr->num.u_value);
			break;
		}
	}
	r_json_free (exports);
	return tool_cmd_response (r2mcp_cmd_text (address? address: strdup ("Export not found"), logs));
}

static char *tool_lookup_symbol(ServerState *ss, RJson *tool_args) {
	ut64 address;
	if (!validate_address_param (ss, tool_args, "address", &address)) {
		return jsonrpc_error_numeric_param ("address");
	}
	return tool_cmd_response (r2mcp_cmdf (ss, "'@0x%"PFMT64x"'%sis.", address, fx (ss)));
}

static char *tool_run_command(ServerState *ss, RJson *tool_args) {
	const char *command;
	if (!validate_required_string_param (tool_args, "command", &command)) {
		return jsonrpc_error_missing_param ("command");
	}
	char *logs;
	char *res = r2mcp_cmd_capture (ss, command, &logs);
	return tool_cmd_response_page (ss, res, logs, tool_args);
}

static char *tool_sql(ServerState *ss, RJson *tool_args) {
	const char *query;
	if (!validate_required_string_param (tool_args, "query", &query)) {
		return jsonrpc_error_missing_param ("query");
	}
	if (R_STR_ISEMPTY (query)) {
		return jsonrpc_error_response (-32602, "Invalid parameter 'query': expected non-empty string", NULL, NULL);
	}
	if (!ss->rstate) {
		return jsonrpc_error_response (-32603, "Cannot run SQL without server state", NULL, NULL);
	}
	RCore *core = ss->rstate->core;
	if (core && !ss->rstate->own_core) {
		ss->rstate->file_opened = core->io && core->io->desc;
	}
	if (!core || !ss->rstate->file_opened) {
		return jsonrpc_error_file_required ();
	}
	char *cmd = r_str_newf ("sql %s", query);
	R_CRITICAL_ENTER (core);
	/* Dispatch directly to a core plugin: SQL operators and quoted text are
	 * data, not r2 redirection, pipes or command separators. */
	r_cons_push (core->cons);
	bool handled = r_core_plugin_check (core->rcmd, cmd);
	char *res = strdup (r_str_get (r_cons_get_buffer (core->cons, NULL)));
	r_cons_pop (core->cons);
	R_CRITICAL_LEAVE (core);
	free (cmd);
	if (!handled) {
		free (res);
		return jsonrpc_error_response (-32603, "No SQL core plugin is loaded; install or load r2xsql", NULL, NULL);
	}
	return tool_cmd_response (res);
}

static char *tool_run_javascript(ServerState *ss, RJson *tool_args) {
	const char *script;
	if (!validate_required_string_param (tool_args, "script", &script)) {
		return jsonrpc_error_missing_param ("script");
	}
	char *encoded = r_base64_encode_dyn ((const ut8 *)script, strlen (script));
	if (!encoded) {
		return jsonrpc_error_response (-32603, "Failed to encode script", NULL, NULL);
	}
	char *cmd = r_str_newf ("js base64:%s", encoded);
	char *res = r2mcp_cmd (ss, cmd);
	free (cmd);
	free (encoded);
	return tool_cmd_response (res);
}

static char *tool_run_frida_script(ServerState *ss, RJson *tool_args) {
	const char *script;
	if (!ss->frida_mode) {
		return jsonrpc_error_response (-32603, "Frida mode is not enabled", NULL, NULL);
	}
	if (!validate_required_string_param (tool_args, "script", &script)) {
		return jsonrpc_error_missing_param ("script");
	}
	char *encoded = r_base64_encode_dyn ((const ut8 *)script, strlen (script));

	if (!encoded) {
		return jsonrpc_error_response (-32603, "Failed to encode script", NULL, NULL);
	}

	char *cmd = r_str_newf (": base64:%s", encoded);
	char *res = r2mcp_cmd (ss, cmd);
	free (cmd);
	free (encoded);
	return tool_cmd_response (res);
}

static char *tool_run_script(ServerState *ss, RJson *tool_args) {
	const char *file_path;
	if (!validate_required_string_param (tool_args, "file_path", &file_path)) {
		return jsonrpc_error_missing_param ("file_path");
	}
	if (R_STR_ISEMPTY (file_path)) {
		return jsonrpc_error_response (-32602, "Empty file_path", NULL, NULL);
	}
	if (ss->http_mode) {
		return jsonrpc_error_response (-32603, "run_script is not supported in HTTP mode", NULL, NULL);
	}
	const char *err = r2mcp_sandbox_check (ss, file_path);
	if (err) {
		return jsonrpc_error_response (-32603, err, NULL, NULL);
	}
	if (!r_sandbox_check (R_SANDBOX_GRAIN_FILES | R_SANDBOX_GRAIN_DISK)) {
		return jsonrpc_error_response (-32603, "Sandbox forbids reading script files", NULL, NULL);
	}
	char *logs;
	char *res = r2mcp_cmd_file (ss, file_path, &logs);
	return tool_cmd_response_page (ss, res, logs, tool_args);
}

static char *tool_list_sessions(ServerState *ss, RJson *tool_args) {
	if (!ss->use_sessions) {
		return jsonrpc_error_response (-32603, "Start r2mcp with -L to support sessions", NULL, NULL);
	}
	(void)tool_args;
	(void)ss;
	// r2agent command doesn't require an open file, run it directly
	char *res = NULL;
	if (ss->http_mode) {
		// In HTTP mode, we can't run r2agent locally, return empty result
		res = strdup ("[]");
	} else {
		// trusted fixed command, the default sandbox grain does not allow exec
		bool was_sandboxed = r_sandbox_enable (false);
		if (was_sandboxed) {
			r_sandbox_disable (true);
		}
		res = r_sys_cmd_str ("r2agent -Lj 2>/dev/null", NULL, NULL);
		if (was_sandboxed) {
			r_sandbox_disable (false);
		}
		if (R_STR_ISEMPTY (res)) {
			free (res);
			res = strdup ("[]");
		}
	}
	return tool_cmd_response (res);
}

static bool is_localhost(const char *url) {
	if (R_STR_ISEMPTY (url)) {
		return false;
	}
	if (!r_str_startswith (url, "http://") && !r_str_startswith (url, "https://")) {
		return false;
	}
	const char *host = strstr (url, "://");
	if (!host) {
		return false;
	}
	host += 3;
	if (R_STR_ISEMPTY (host)) {
		return false;
	}
	if (r_str_startswith (host, "localhost")) {
		char ch = host[9];
		return ch == 0 || ch == ':' || ch == '/' || ch == '?';
	}
	if (r_str_startswith (host, "127.0.0.1")) {
		char ch = host[9];
		return ch == 0 || ch == ':' || ch == '/' || ch == '?';
	}
	if (r_str_startswith (host, "[::1]")) {
		char ch = host[5];
		return ch == 0 || ch == ':' || ch == '/' || ch == '?';
	}
	return false;
}

static char *tool_open_session(ServerState *ss, RJson *tool_args) {
	if (!ss->use_sessions) {
		return jsonrpc_error_response (-32603, "Start r2mcp with -L to support sessions", NULL, NULL);
	}
	const char *url;
	if (!validate_required_string_param (tool_args, "url", &url)) {
		return jsonrpc_error_missing_param ("url");
	}
	if (!is_localhost (url)) {
		return jsonrpc_error_response (-32603, "Only localhost session URLs are allowed", NULL, NULL);
	}

	// Preserve the previous baseurl even when reconnecting from one remote
	// session to another, so failed probes can fully restore the old state.
	char *old_baseurl = NULL;
	bool old_http_mode = ss->http_mode;
	if (ss->baseurl) {
		old_baseurl = strdup (ss->baseurl);
	}

	// Set up HTTP mode for this session
	ss->http_mode = true;
	free (ss->baseurl);
	ss->baseurl = strdup (url);

	// Test the connection by running a simple command
	char *test_result = r2mcp_cmd (ss, "i");
	if (!test_result || strstr (test_result, "HTTP request failed")) {
		// Restore previous state if connection failed
		ss->http_mode = old_http_mode;
		free (ss->baseurl);
		ss->baseurl = old_baseurl;
		free (test_result);

		char *error_msg = r_str_newf ("Failed to connect to URL: %s", url);
		char *error_resp = jsonrpc_error_response (-32603, error_msg, NULL, NULL);
		free (error_msg);
		return error_resp;
	}

	free (test_result);
	free (old_baseurl);

	ss->rstate->file_opened = true;
	ss->rstate->current_baddr = UT64_MAX;
	ss->rstate->analyze_level = -1;

	char *success_msg = r_str_newf ("Successfully connected to remote r2 instance at %s", url);
	char *response = jsonrpc_tooltext_response (success_msg);
	free (success_msg);
	return response;
}

static char *tool_close_session(ServerState *ss, RJson *tool_args) {
	if (!ss->use_sessions) {
		return jsonrpc_error_response (-32603, "Start r2mcp with -L to support sessions", NULL, NULL);
	}
	(void)tool_args;

	if (!ss->http_mode) {
		return jsonrpc_tooltext_response ("No active remote session to close.");
	}

	// Clear the HTTP mode and baseurl
	ss->http_mode = false;
	ss->frida_mode = false;
	ss->rstate->file_opened = false;
	ss->rstate->current_baddr = UT64_MAX;
	free (ss->rstate->current_file);
	ss->rstate->current_file = NULL;
	ss->rstate->analyze_level = -1;
	free (ss->baseurl);
	ss->baseurl = NULL;

	return jsonrpc_tooltext_response ("Remote session closed successfully.");
}

#if R_LIB_ABIVERSION >= 106
static void pj_append_rjson(PJ *pj, RJson *j) {
	return pj_rj (pj, j);
}

#else
static void pj_append_rjson(PJ *pj, RJson *j) {
	if (!j) {
		pj_null (pj);
		return;
	}
	switch (j->type) {
	case R_JSON_NULL:
		pj_null (pj);
		break;
	case R_JSON_BOOLEAN:
		pj_b (pj, j->num.u_value);
		break;
	case R_JSON_INTEGER:
		pj_n (pj, j->num.s_value);
		break;
	case R_JSON_DOUBLE:
		pj_d (pj, j->num.dbl_value);
		break;
	case R_JSON_STRING:
		pj_s (pj, j->str_value);
		break;
	case R_JSON_ARRAY:
		pj_a (pj);
		RJson *child = j->children.first;
		while (child) {
			pj_append_rjson (pj, child);
			child = child->next;
		}
		pj_end (pj);
		break;
	case R_JSON_OBJECT:
		pj_o (pj);
		child = j->children.first;
		while (child) {
			pj_k (pj, child->key);
			pj_append_rjson (pj, child);
			child = child->next;
		}
		pj_end (pj);
		break;
	}
}
#endif

static char *check_supervisor_permission(ServerState *ss, const char *tool_name, RJson *tool_args, char **new_tool_name_out, RJson **new_tool_args_out, RJson **parsed_json_out, char **parsed_buf_out) {
	if (!ss->svc_baseurl) {
		return NULL;
	}
	*parsed_json_out = NULL;
	*parsed_buf_out = NULL;
	PJ *pj = pj_new ();
	pj_o (pj);
	pj_ks (pj, "tool", tool_name);
	pj_k (pj, "arguments");
	pj_append_rjson (pj, tool_args);
	pj_k (pj, "available_tools");
	pj_a (pj);
	ToolMode mode = current_mode (ss);
	size_t i;
	for (i = 0; tool_specs[i].name; i++) {
		ToolSpec *t = &tool_specs[i];
		if (tool_available (ss, t, mode)) {
			pj_s (pj, t->name);
		}
	}
	pj_end (pj);
	pj_end (pj);
	char *req = pj_drain (pj);
	int rc;
	char *resp = curl_post_capture (ss->svc_baseurl, req, &rc);
	free (req);
	if (!resp || rc != 0) {
		free (resp);
		return NULL;
	}
	*parsed_json_out = r_json_parse (resp);
	if (!*parsed_json_out) {
		free (resp);
		return NULL;
	}
	const char *err = r_json_get_str (*parsed_json_out, "error");
	if (err) {
		char *error_resp = jsonrpc_error_response (-32000, err, NULL, NULL);
		r_json_free (*parsed_json_out);
		*parsed_json_out = NULL;
		free (resp);
		return error_resp;
	}
	const char *r2cmd = r_json_get_str (*parsed_json_out, "r2cmd");
	if (r2cmd) {
		r_json_free (*parsed_json_out);
		*parsed_json_out = NULL;
		free (resp);
		return jsonrpc_error_response (-32000, "Supervisor responses with 'r2cmd' are not allowed. Return 'tool' + 'arguments' instead.", NULL, NULL);
	}
	const RJson *new_args = r_json_get (*parsed_json_out, "arguments");
	if (new_args) {
		const char *new_tool = r_json_get_str (*parsed_json_out, "tool");
		if (new_tool && strcmp (new_tool, tool_name)) {
			*new_tool_name_out = strdup (new_tool);
		}
		*new_tool_args_out = (RJson *)new_args;
		*parsed_buf_out = resp;
	} else {
		r_json_free (*parsed_json_out);
		*parsed_json_out = NULL;
		free (resp);
	}
	return NULL;
}

// Main dispatcher that handles tool calls. Returns heap-allocated JSON
// string representing the tool "result" (caller must free it).
char *tools_call(ServerState *ss, const char *tool_name, RJson *tool_args) {
	RJson nil = { 0 };
	if (!tool_args) {
		tool_args = &nil;
	}
	char *result = NULL;
	char *allocated_tool_name = NULL;
	RJson *parsed_json = NULL;
	char *parsed_buf = NULL;
	if (!tool_name) {
		result = jsonrpc_error_missing_param ("name");
		goto cleanup;
	}
	ToolMode mode = current_mode (ss);
	ToolSpec *t = tool_spec_by_name (tool_name);
	// Enforce tool availability per mode unless permissive is enabled
	if (!t || !tool_available (ss, t, mode)) {
		result = jsonrpc_error_tool_not_allowed (tool_name);
		goto cleanup;
	}

	// Supervisor control check
	char *supervisor_override = check_supervisor_permission (ss, tool_name, tool_args, &allocated_tool_name, &tool_args, &parsed_json, &parsed_buf);
	if (supervisor_override) {
		result = supervisor_override;
		goto cleanup;
	}
	if (allocated_tool_name) {
		tool_name = allocated_tool_name;
		t = tool_spec_by_name (tool_name);
	}

	// Special-case: open_file
	if (!strcmp (tool_name, "open_file")) {
		if (ss->http_mode) {
			char *res = r2mcp_cmd (ss, "i");
			char *foo = r_str_newf ("File was already opened, this are the details:\n%s", res);
			char *out = jsonrpc_tooltext_response (foo);
			free (res);
			free (foo);
			result = out;
			goto cleanup;
		}
		const char *filepath;
		if (!validate_required_string_param (tool_args, "file_path", &filepath)) {
			result = jsonrpc_error_missing_param ("file_path");
			goto cleanup;
		}
		ut64 baddr = UT64_MAX;
		char *baddr_error = NULL;
		if (!rjson_get_baddr_param (tool_args, &baddr, &baddr_error)) {
			result = jsonrpc_error_response (-32602, baddr_error, NULL, NULL);
			free (baddr_error);
			goto cleanup;
		}
		// Optional explicit arch/bits/cpu, for raw/headerless binaries (eg.
		// MCU firmware .bin dumps) that cannot be autodetected and would
		// otherwise disassemble with the host's default arch.
		const char *arch = r_json_get_str (tool_args, "arch");
		const char *cpu = r_json_get_str (tool_args, "cpu");
		int bits = 0;
		(void)rjson_get_int_param (ss, tool_args, "bits", &bits);

		char *filteredpath = strdup (filepath);
		r_str_replace_ch (filteredpath, '`', 0, true);
		if (r_str_startswith (filteredpath, "file://")) {
			char *localpath = filteredpath + strlen ("file://");
			memmove (filteredpath, localpath, strlen (localpath) + 1);
		}
		const char *path_error = r2mcp_open_path_check (ss, filteredpath);
		if (path_error) {
			R_LOG_ERROR ("%s", path_error);
			free (filteredpath);
			result = jsonrpc_tooltext_response ("Failed to open file.");
			goto cleanup;
		}
		if (ss->rstate->file_opened && ss->rstate->current_file && !strcmp (ss->rstate->current_file, filteredpath) && ss->rstate->current_baddr == baddr) {
			int func_count = r2_function_count (ss);
			int prev_level = ss->rstate->analyze_level;
			char *text;
			if (func_count > 0 && prev_level >= 0) {
				text = r_str_newf ("File already opened and analyzed: %s (level %d, %d functions). Skip calling analyze again unless you want a deeper level.", ss->rstate->current_file, prev_level, func_count);
			} else if (prev_level >= 0) {
				text = r_str_newf ("File already opened: %s (analyze ran at level %d but no functions were found; consider a higher level).", ss->rstate->current_file, prev_level);
				ss->rstate->analyze_level = -1;
			} else {
				text = r_str_newf ("File already opened: %s (not yet analyzed; call analyze to discover functions).", ss->rstate->current_file);
			}
			result = jsonrpc_tooltext_response (text);
			free (text);
			free (filteredpath);
			goto cleanup;
		}

		bool had_file_opened = ss->rstate->file_opened;
		char *previous_file = (had_file_opened && ss->rstate->current_file)? strdup (ss->rstate->current_file): NULL;
		if (had_file_opened) {
			char *close_res = tool_close_file (ss, &nil);
			free (close_res);
		}
		bool success = r2_open_file (ss, filteredpath, baddr, arch, bits, cpu);
		free (filteredpath);
		if (success && previous_file) {
			char *text = r_str_newf ("Closed previously opened file: %s\nFile opened successfully.", previous_file);
			result = jsonrpc_tooltext_response (text);
			free (text);
		} else {
			result = jsonrpc_tooltext_response (success? "File opened successfully.": "Failed to open file.");
		}
		free (previous_file);
		goto cleanup;
	}

	// Special-case: open_session
	if (!strcmp (tool_name, "open_session")) {
		result = tool_open_session (ss, tool_args);
		goto cleanup;
	}

	// Special-case: list_sessions
	if (!strcmp (tool_name, "list_sessions")) {
		result = tool_list_sessions (ss, tool_args);
		goto cleanup;
	}

	// Special-case: close_session
	if (!strcmp (tool_name, "close_session")) {
		result = tool_close_session (ss, tool_args);
		goto cleanup;
	}

	if (!ss->http_mode && !ss->rstate->file_opened) {
		if (!strcmp (tool_name, "list_functions")) {
			result = jsonrpc_tooltext_response ("No file is currently open. Call open_file first, then call list_functions again.");
			goto cleanup;
		}
		result = jsonrpc_error_file_required ();
		goto cleanup;
	}

	if (t && t->schema_json) {
		ValidationResult vr = validate_arguments (tool_args, t->schema_json, tool_num (ss));
		if (!vr.valid) {
			result = jsonrpc_error_response (-32602, vr.error_message, NULL, NULL);
			free (vr.error_message);
			goto cleanup;
		}
	}

	if (t && t->func) {
		result = t->func (ss, tool_args);
		goto cleanup;
	}

	char *tmp = r_str_newf ("Unknown tool: %s", tool_name);
	char *err = jsonrpc_error_response (-32602, tmp, NULL, NULL);
	free (tmp);
	result = err;
	goto cleanup;

cleanup:
	free (allocated_tool_name);
	r_json_free (parsed_json);
	free (parsed_buf);
	return result;
}
#define TOOL_SCHEMA_PAGINATION(unit) "\"cursor\":{\"type\":\"string\",\"description\":\"Cursor for pagination (" unit " number to start from)\"},\"page_size\":{\"type\":\"integer\",\"description\":\"Number of " unit "s per page (default: 1000, max: 10000)\"}"
#define TOOL_SCHEMA_PAGE_PROPS TOOL_SCHEMA_PAGINATION ("line")
#define TOOL_SCHEMA_FILTER_COUNT_PROPS "\"filter\":{\"type\":\"string\",\"description\":\"Regular expression to filter the results\"},\"count\":{\"type\":\"boolean\",\"description\":\"If true, return only the number of matching results instead of the full list\"}"
#define TOOL_SCHEMA_LIST_PROPS TOOL_SCHEMA_FILTER_COUNT_PROPS "," TOOL_SCHEMA_PAGE_PROPS
#define TOOL_SCHEMA_LIST "{\"type\":\"object\",\"properties\":{" TOOL_SCHEMA_LIST_PROPS "}}"
#define TOOL_SCHEMA_LIST_WITH_STRING_PARAM(name, desc) "{\"type\":\"object\",\"properties\":{\"" name "\":{\"type\":\"string\",\"description\":\"" desc "\"}," TOOL_SCHEMA_LIST_PROPS "},\"required\":[\"" name "\"]}"
#define TOOL_SCHEMA_ADDRESS(desc, props) "{\"type\":\"object\",\"properties\":{\"address\":{\"type\":\"string\",\"description\":\"" desc ": numeric expression (e.g. sym.main + 4 or 0x401000)\"}," props "},\"required\":[\"address\"]}"
#define TOOL_SCHEMA_ADDRESS_PAGE(desc, props) TOOL_SCHEMA_ADDRESS (desc, props TOOL_SCHEMA_PAGE_PROPS)
#define TOOL_SCHEMA_BYTES_PROP "\"bytes\":{\"type\":\"boolean\",\"description\":\"Include opcode bytes and return instructions under ops in JSON content modes (default: false)\"}"
#define TOOL_SCHEMA_COMMAND_PAGE "{\"type\":\"object\",\"properties\":{\"command\":{\"type\":\"string\",\"description\":\"The radare2 command to execute\"}," TOOL_SCHEMA_PAGE_PROPS "},\"required\":[\"command\"]}"
#define TOOL_SCHEMA_SQL "{\"type\":\"object\",\"properties\":{\"query\":{\"type\":\"string\",\"description\":\"SQL statement to pass to the loaded SQL core plugin (r2xsql)\"}},\"required\":[\"query\"]}"
#define TOOL_SCHEMA_SCRIPT_FILE_PAGE "{\"type\":\"object\",\"properties\":{\"file_path\":{\"type\":\"string\",\"description\":\"Absolute path to the radare2 script file to execute\"}," TOOL_SCHEMA_PAGE_PROPS "},\"required\":[\"file_path\"]}"

ToolSpec tool_specs[] = {
	{ "open_file", "Opens a binary file with radare2 for analysis <think>Call this tool before any other one from r2mcp. Use an absolute file_path</think>", "{\"type\":\"object\",\"properties\":{\"file_path\":{\"type\":\"string\",\"description\":\"Path to the file to open\"},\"baddr\":{\"type\":\"string\",\"description\":\"Optional base address for PIE binaries, same as radare2 -B / -m (for example 0x400000). For raw/headerless files (no ELF/PE magic), this now also creates an explicit io map so the file's content actually appears at this address, matching radare2 CLI's -m behavior\"},\"arch\":{\"type\":\"string\",\"description\":\"Optional asm.arch override (eg. 'arm'), same as radare2 -a. Needed for raw/headerless binaries which cannot be autodetected and would otherwise default to the host arch\"},\"bits\":{\"type\":\"string\",\"description\":\"Optional asm.bits override (eg. 16 for ARM Thumb), same as radare2 -b\"},\"cpu\":{\"type\":\"string\",\"description\":\"Optional asm.cpu override (eg. 'cortex'), same as radare2 -k/-e asm.cpu\"}},\"required\":[\"file_path\"]}", TOOL_MODE_NORMAL | TOOL_MODE_MINI, NULL },
	{ "run_javascript", "Executes JavaScript code using radare2's qjs runtime", "{\"type\":\"object\",\"properties\":{\"script\":{\"type\":\"string\",\"description\":\"The JavaScript code to execute\"}},\"required\":[\"script\"]}", TOOL_MODE_NORMAL | TOOL_MODE_MINI | TOOL_MODE_HTTP | TOOL_MODE_EXEC, tool_run_javascript },
	{ "run_frida_script", "Executes Frida JavaScript code", "{\"type\":\"object\",\"properties\":{\"script\":{\"type\":\"string\",\"description\":\"The script code to execute\"}},\"required\":[\"script\"]}", TOOL_MODE_FRIDA | TOOL_MODE_EXEC, tool_run_frida_script },
	{ "run_command", "Executes a raw radare2 command directly", TOOL_SCHEMA_COMMAND_PAGE, TOOL_MODE_NORMAL | TOOL_MODE_MINI | TOOL_MODE_HTTP | TOOL_MODE_EXEC, tool_run_command },
	{ "sql", "Runs one SQL statement through a loaded SQL core plugin such as r2xsql; supports reads and writes", TOOL_SCHEMA_SQL, TOOL_MODE_NORMAL | TOOL_MODE_MINI, tool_sql },
	{ "run_script", "Runs a local radare2 command script file through r2's command-file API. The path must satisfy MCP path policy and the active r2 sandbox.", TOOL_SCHEMA_SCRIPT_FILE_PAGE, TOOL_MODE_NORMAL | TOOL_MODE_MINI | TOOL_MODE_FRIDA | TOOL_MODE_EXEC, tool_run_script },
	{ "list_sessions", "Lists available r2agent sessions in JSON format", "{\"type\":\"object\",\"properties\":{}}", TOOL_MODE_SESSIONS, tool_list_sessions },
	{ "open_session", "Connects to a remote r2 instance using r2pipe API", "{\"type\":\"object\",\"properties\":{\"url\":{\"type\":\"string\",\"description\":\"URL of the remote r2 instance to connect to\"}},\"required\":[\"url\"]}", TOOL_MODE_SESSIONS, tool_open_session },
	{ "close_session", "Close the currently open remote session", "{\"type\":\"object\",\"properties\":{}}", TOOL_MODE_SESSIONS, tool_close_session },
	{ "close_file", "Close the currently open file", "{\"type\":\"object\",\"properties\":{}}", TOOL_MODE_NORMAL, tool_close_file },
	{ "list_functions", "Lists all functions discovered during analysis", "{\"type\":\"object\",\"properties\":{\"only_named\":{\"type\":\"boolean\",\"description\":\"If true, only list functions with named symbols (excludes functions with numeric suffixes like sym.func.1000016c8)\"},\"filter\":{\"type\":\"string\",\"description\":\"Regular expression to filter the results\"},\"count\":{\"type\":\"boolean\",\"description\":\"If true, return only the number of matching results instead of the full list\"},\"start\":{\"type\":\"integer\",\"description\":\"Starting index for pagination (default: 0)\"},\"max_length\":{\"type\":\"integer\",\"description\":\"Maximum number of results to return, -1 for all (default: 50)\"}}}", TOOL_MODE_NORMAL | TOOL_MODE_MINI | TOOL_MODE_HTTP | TOOL_MODE_RO, tool_list_functions },
	{ "list_functions_tree", "Lists functions and successors (aflmu)", TOOL_SCHEMA_LIST, TOOL_MODE_NORMAL | TOOL_MODE_MINI | TOOL_MODE_HTTP | TOOL_MODE_RO, tool_list_functions_tree },
	{ "list_libraries", "Lists all shared libraries linked to the binary", TOOL_SCHEMA_LIST, TOOL_MODE_NORMAL | TOOL_MODE_MINI | TOOL_MODE_HTTP | TOOL_MODE_RO | TOOL_MODE_FRIDA, tool_list_libraries },
	{ "list_imports", "Lists imported symbols (note: use list_symbols for addresses with sym.imp. prefix)", TOOL_SCHEMA_LIST, TOOL_MODE_NORMAL | TOOL_MODE_MINI | TOOL_MODE_HTTP | TOOL_MODE_RO | TOOL_MODE_FRIDA, tool_list_imports },
	{ "list_exports", "Lists exported symbols from the binary or process", TOOL_SCHEMA_LIST, TOOL_MODE_NORMAL | TOOL_MODE_MINI | TOOL_MODE_HTTP | TOOL_MODE_RO | TOOL_MODE_FRIDA, tool_list_exports },
	{ "list_sections", "Displays memory sections and segments from the binary", TOOL_SCHEMA_LIST, TOOL_MODE_NORMAL | TOOL_MODE_HTTP | TOOL_MODE_RO | TOOL_MODE_FRIDA, tool_list_sections },
	{ "list_memory_maps", "Lists memory regions of the process with addresses and permissions", TOOL_SCHEMA_LIST, TOOL_MODE_NORMAL | TOOL_MODE_HTTP | TOOL_MODE_FRIDA, tool_list_memory_maps },
	{ "show_function_details", "Shows details of the function containing the given address (default: current seek). JSON output includes named attributes when supported by radare2.", "{\"type\":\"object\",\"properties\":{\"address\":{\"type\":\"string\",\"description\":\"Optional address expression (e.g. sym.main or 0x401000); omit to use current seek\"}}}", TOOL_MODE_NORMAL | TOOL_MODE_RO, tool_show_function_details },
	{ "show_function_graph", "Shows the basic blocks and successors of the function containing the given address", TOOL_SCHEMA_ADDRESS ("Address within the function", "\"instructions\":{\"type\":\"boolean\",\"description\":\"Include the instructions in each basic block (default: false)\"}," TOOL_SCHEMA_PAGINATION ("basic block")), TOOL_MODE_NORMAL | TOOL_MODE_RO, tool_show_function_graph },
	{ "get_current_address", "Shows the current position and function name", "{\"type\":\"object\",\"properties\":{}}", TOOL_MODE_NORMAL | TOOL_MODE_RO, tool_get_current_address },
	{ "show_info", "Displays information about the binary or target process", "{\"type\":\"object\",\"properties\":{}}", TOOL_MODE_NORMAL | TOOL_MODE_MINI | TOOL_MODE_HTTP | TOOL_MODE_RO | TOOL_MODE_FRIDA, tool_show_info },
	{ "list_symbols", "Shows all symbols (functions, variables, imports) with addresses", TOOL_SCHEMA_LIST, TOOL_MODE_NORMAL | TOOL_MODE_MINI | TOOL_MODE_HTTP | TOOL_MODE_RO | TOOL_MODE_FRIDA, tool_list_symbols },
	{ "list_entrypoints", "Displays program entrypoints, constructors and main function", "{\"type\":\"object\",\"properties\":{}}", TOOL_MODE_NORMAL | TOOL_MODE_MINI | TOOL_MODE_HTTP | TOOL_MODE_RO | TOOL_MODE_FRIDA, tool_list_entrypoints },
	{ "list_methods", "Lists all methods belonging to the specified class", TOOL_SCHEMA_LIST_WITH_STRING_PARAM ("classname", "Name of the class to list methods for"), TOOL_MODE_NORMAL | TOOL_MODE_RO | TOOL_MODE_FRIDA, tool_list_methods },
	{ "list_classes", "Lists class names from various languages (C++, ObjC, Swift, Java, Dalvik)", TOOL_SCHEMA_LIST, TOOL_MODE_NORMAL | TOOL_MODE_RO | TOOL_MODE_FRIDA, tool_list_classes },
	{ "list_decompilers", "Shows all available decompiler backends", "{\"type\":\"object\",\"properties\":{}}", TOOL_MODE_NORMAL | TOOL_MODE_RO, tool_list_decompilers },
	{ "rename_function", "Renames the function at the specified address", "{\"type\":\"object\",\"properties\":{\"name\":{\"type\":\"string\",\"description\":\"New function name\"},\"address\":{\"type\":\"string\",\"description\":\"Address expression (e.g. sym.main + 4 or 0x401000)\"}},\"required\":[\"name\",\"address\"]}", TOOL_MODE_NORMAL, tool_rename_function },
	{ "rename_flag", "Renames a local variable or data reference within the specified address", "{\"type\":\"object\",\"properties\":{\"address\":{\"type\":\"string\",\"description\":\"Address expression (e.g. sym.main + 4 or 0x401000)\"},\"name\":{\"type\":\"string\",\"description\":\"Current variable name or data reference\"},\"new_name\":{\"type\":\"string\",\"description\":\"New variable name or data reference\"}},\"required\":[\"address\",\"name\",\"new_name\"]}", TOOL_MODE_NORMAL | TOOL_MODE_HTTP, tool_rename_flag },
	{ "use_decompiler", "Selects which decompiler backend to use (default: pdc)", "{\"type\":\"object\",\"properties\":{\"name\":{\"type\":\"string\",\"description\":\"Name of the decompiler\"}},\"required\":[\"name\"]}", TOOL_MODE_NORMAL, tool_use_decompiler },
	{ "get_function_prototype", "Retrieves the function signature at the specified address", "{\"type\":\"object\",\"properties\":{\"address\":{\"type\":\"string\",\"description\":\"Address expression (e.g. sym.main + 4 or 0x401000)\"}},\"required\":[\"address\"]}", TOOL_MODE_NORMAL | TOOL_MODE_RO, tool_get_function_prototype },
	{ "set_function_prototype", "Sets the function signature (return type, name, arguments)", "{\"type\":\"object\",\"properties\":{\"address\":{\"type\":\"string\",\"description\":\"Address expression (e.g. sym.main + 4 or 0x401000)\"},\"prototype\":{\"type\":\"string\",\"description\":\"Function signature in C-like syntax\"}},\"required\":[\"address\",\"prototype\"]}", TOOL_MODE_NORMAL, tool_set_function_prototype },
	{ "set_comment", "Adds a comment at the specified address", "{\"type\":\"object\",\"properties\":{\"address\":{\"type\":\"string\",\"description\":\"Address expression (e.g. sym.main + 4 or 0x401000)\"},\"message\":{\"type\":\"string\",\"description\":\"Comment text to use\"}},\"required\":[\"address\",\"message\"]}", TOOL_MODE_NORMAL | TOOL_MODE_HTTP, tool_set_comment },
	{ "list_strings", "Lists strings from data sections with optional regex filter", TOOL_SCHEMA_LIST, TOOL_MODE_NORMAL | TOOL_MODE_MINI | TOOL_MODE_HTTP | TOOL_MODE_RO | TOOL_MODE_FRIDA, tool_list_strings },
	{ "list_all_strings", "Scans the entire binary for strings with optional regex filter", TOOL_SCHEMA_LIST, TOOL_MODE_NORMAL | TOOL_MODE_RO, tool_list_all_strings },
	{ "analyze", "Runs binary analysis with optional depth level", "{\"type\":\"object\",\"properties\":{\"level\":{\"type\":\"number\",\"description\":\"Analysis level (0-4, higher is more thorough)\"},\"timeout_seconds\":{\"type\":\"integer\",\"description\":\"Optional maximum analysis time in seconds for this call only. Use 0 to disable the timeout.\"}},\"required\":[]}", TOOL_MODE_NORMAL | TOOL_MODE_MINI | TOOL_MODE_HTTP | TOOL_MODE_FRIDA, tool_analyze },
	{ "xrefs_to", "Finds all code references to the specified address", "{\"type\":\"object\",\"properties\":{\"address\":{\"type\":\"string\",\"description\":\"Address expression (e.g. sym.main + 4 or 0x401000)\"}},\"required\":[\"address\"]}", TOOL_MODE_NORMAL | TOOL_MODE_MINI | TOOL_MODE_HTTP | TOOL_MODE_RO, tool_xrefs_to },
	{ "xrefs_from", "Finds all code and data references from the instruction at the specified address, or from its whole function", "{\"type\":\"object\",\"properties\":{\"address\":{\"type\":\"string\",\"description\":\"Address expression (e.g. sym.main + 4 or 0x401000)\"},\"function\":{\"type\":\"boolean\",\"description\":\"If true, list the references from every instruction of the function at the address instead of only the instruction at the address\"}," TOOL_SCHEMA_PAGE_PROPS "},\"required\":[\"address\"]}", TOOL_MODE_NORMAL | TOOL_MODE_MINI | TOOL_MODE_HTTP | TOOL_MODE_RO, tool_xrefs_from },
	{ "decompile_function", "Show C-like pseudocode of the function in the given address. <think>Use this to inspect the code in a function, do not run multiple times in the same offset</think>", TOOL_SCHEMA_ADDRESS_PAGE ("Address of the function to decompile", ""), TOOL_MODE_NORMAL | TOOL_MODE_MINI | TOOL_MODE_HTTP | TOOL_MODE_RO, tool_decompile_function },
	{ "list_files", "Lists files in the specified path using radare2's ls -q command. Files ending with / are directories, otherwise they are files.", TOOL_SCHEMA_LIST_WITH_STRING_PARAM ("path", "Path to list files from"), TOOL_MODE_NORMAL | TOOL_MODE_MINI | TOOL_MODE_HTTP | TOOL_MODE_RO, tool_list_files },
	{ "disassemble_function", "Shows assembly listing of the function at the specified address", TOOL_SCHEMA_ADDRESS_PAGE ("Address of the function to disassemble", TOOL_SCHEMA_BYTES_PROP ","), TOOL_MODE_NORMAL | TOOL_MODE_RO, tool_disassemble_function },
	{ "disassemble", "Disassembles a specific number of instructions from an address <think>Use this tool to inspect a portion of memory as code without depending on function analysis boundaries. Use this tool when functions are large and you are only interested on few instructions</think>", "{\"type\":\"object\",\"properties\":{\"address\":{\"type\":\"string\",\"description\":\"Address expression (e.g. sym.main + 4 or 0x401000)\"},\"num_instructions\":{\"type\":\"integer\",\"description\":\"Number of instructions to disassemble (default: 10)\"}," TOOL_SCHEMA_BYTES_PROP "},\"required\":[\"address\"]}", TOOL_MODE_NORMAL | TOOL_MODE_RO | TOOL_MODE_FRIDA, tool_disassemble },
	{ "calculate", "Evaluate a math expression using core->num (r_num_math). Usecases: do proper 64-bit math, resolve addresses for flag names/symbols, and avoid hallucinated results.", "{\"type\":\"object\",\"properties\":{\"expression\":{\"type\":\"string\",\"description\":\"Math expression to evaluate (eg. 0x100 + sym.flag - 4)\"}},\"required\":[\"expression\"]}", TOOL_MODE_NORMAL | TOOL_MODE_MINI | TOOL_MODE_RO | TOOL_MODE_FRIDA, tool_calculate },
	{ "get_pid", "Get the process ID of the target process", "{\"type\":\"object\",\"properties\":{}}", TOOL_MODE_NORMAL | TOOL_MODE_FRIDA, tool_get_pid },
	{ "list_threads", "List all threads in the target process with their IDs and state", TOOL_SCHEMA_LIST, TOOL_MODE_NORMAL | TOOL_MODE_FRIDA, tool_list_threads },
	{ "dump_registers", "Show register values for the target process threads", "{\"type\":\"object\",\"properties\":{\"thread_id\":{\"type\":\"integer\",\"description\":\"Optional thread ID to show registers for a specific thread\"}}}", TOOL_MODE_NORMAL | TOOL_MODE_FRIDA, tool_dump_registers },
	{ "hexdump", "Print memory contents in hexdump style at the given address", "{\"type\":\"object\",\"properties\":{\"address\":{\"type\":\"string\",\"description\":\"Address expression (e.g. sym.main + 4 or 0x401000)\"},\"size\":{\"type\":\"string\",\"description\":\"Positive byte count as a numeric expression (omit or use empty string for default size)\"}},\"required\":[\"address\"]}", TOOL_MODE_NORMAL | TOOL_MODE_RO | TOOL_MODE_FRIDA, tool_hexdump },
	{ "memory_map_here", "Show memory map information at the current address", "{\"type\":\"object\",\"properties\":{}}", TOOL_MODE_NORMAL | TOOL_MODE_FRIDA, tool_memory_map_here },
	{ "list_heap_allocations", "List malloc/heap memory ranges in the target process", TOOL_SCHEMA_LIST, TOOL_MODE_NORMAL | TOOL_MODE_FRIDA, tool_list_heap_allocations },
	{ "alloc_memory", "Allocate memory in the target process heap. Provide either size (bytes) or string to allocate", "{\"type\":\"object\",\"properties\":{\"size\":{\"type\":\"integer\",\"description\":\"Number of bytes to allocate (numeric expressions are accepted as strings)\"},\"string\":{\"type\":\"string\",\"description\":\"String to allocate in target heap (returns its address)\"}}}", TOOL_MODE_FRIDA, tool_alloc_memory },
	{ "change_memory_protection", "Change memory protection (rwx) at the given address and size", "{\"type\":\"object\",\"properties\":{\"address\":{\"type\":\"string\",\"description\":\"Address expression (e.g. sym.main + 4 or 0x401000)\"},\"size\":{\"type\":\"integer\",\"description\":\"Size in bytes of the region (numeric expressions are accepted as strings)\"},\"protection\":{\"type\":\"string\",\"description\":\"New protection string (e.g. rwx, r-x, rw-)\"}},\"required\":[\"address\",\"size\",\"protection\"]}", TOOL_MODE_FRIDA, tool_change_memory_protection },
	{ "search", "Search for strings, hex patterns, wide strings, or numeric values", "{\"type\":\"object\",\"properties\":{\"query\":{\"type\":\"string\",\"description\":\"The search query (string, hex bytes, or numeric expression for value search)\"},\"type\":{\"type\":\"string\",\"description\":\"Search type: string (default), hex, wide, or value\"},\"value_size\":{\"type\":\"integer\",\"description\":\"For value search: byte width 1, 2, 4 (default), or 8\"}},\"required\":[\"query\"]}", TOOL_MODE_NORMAL | TOOL_MODE_FRIDA, tool_search },
	{ "search_gadgets", "Search the executable maps for ROP, JOP and COP gadgets (radare2 /g, formerly /R)", "{\"type\":\"object\",\"properties\":{\"query\":{\"type\":\"string\",\"description\":\"Optional filter on the instructions of the gadget; several instructions are separated with ; and matched in that order (e.g. pop rdi;ret)\"},\"type\":{\"type\":\"string\",\"description\":\"Last instruction of the gadget: any (default), ret, call, or jmp\"},\"regex\":{\"type\":\"boolean\",\"description\":\"If true, each instruction of the query is a regular expression\"}," TOOL_SCHEMA_PAGE_PROPS "}}", TOOL_MODE_NORMAL | TOOL_MODE_RO, tool_search_gadgets },
	{ "lookup_address", "Describe what is at a given address (flag name, symbol, module)", "{\"type\":\"object\",\"properties\":{\"address\":{\"type\":\"string\",\"description\":\"Address expression (e.g. sym.main + 4 or 0x401000)\"}},\"required\":[\"address\"]}", TOOL_MODE_NORMAL | TOOL_MODE_RO | TOOL_MODE_FRIDA, tool_lookup_address },
	{ "lookup_export", "Resolve an export name to its implementation address", "{\"type\":\"object\",\"properties\":{\"name\":{\"type\":\"string\",\"description\":\"Export name to look up\"}},\"required\":[\"name\"]}", TOOL_MODE_NORMAL | TOOL_MODE_RO | TOOL_MODE_FRIDA, tool_lookup_export },
	{ "lookup_symbol", "Resolve an address to its symbol name", "{\"type\":\"object\",\"properties\":{\"address\":{\"type\":\"string\",\"description\":\"Address expression (e.g. sym.main + 4 or 0x401000)\"}},\"required\":[\"address\"]}", TOOL_MODE_NORMAL | TOOL_MODE_RO | TOOL_MODE_FRIDA, tool_lookup_symbol },
	{ NULL, NULL, NULL, 0, NULL }
};
