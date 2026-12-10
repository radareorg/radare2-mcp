/* r2mcp - MIT - Copyright 2026 - pancake */

#include "r2mcp.h"
#include "tools.h"

#if R2__UNIX__ && !defined(__wasi__)
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define R2CLI_DEFAULT_SESSION "default"
#define R2CLI_DEFAULT_IDLE 7200
#define R2CLI_START_TIMEOUT_MS 15000

enum {
	R2CLI_OK = 0,
	R2CLI_TOOL_ERROR = 1,
	R2CLI_USAGE_ERROR = 2,
	R2CLI_SESSION_ERROR = 3,
};

typedef struct {
	const char *argv0;
	const char *session;
	bool json_output;
	bool run_tools;
	char *decompiler;
	char *grain;
	bool mode_given;
	int idle_timeout;
	char *dir;
	char *state_path;
	char *catalog_buf;
	RJson *catalog;
	int lock_fd;
	int pid;
	int port;
	char *token;
	char *file;
	bool state_run_tools;
	char *state_decompiler;
	char *state_grain;
} R2Cli;

static void r2cli_usage(void) {
	printf ("Usage: r2cli [-jr] [-d decompiler] [-g grain] [-s session] <tool> [key=value ...]\n"
		"       r2cli help [tool] | status | stop\n");
}

static bool r2cli_session_name_valid(const char *name) {
	const char *p;
	if (R_STR_ISEMPTY (name) || *name == '.') {
		return false;
	}
	for (p = name; *p; p++) {
		if (!isalnum ((ut8)*p) && !strchr ("_.-", *p)) {
			return false;
		}
	}
	return true;
}

static char *r2cli_flags(bool run_tools, const char *decompiler, const char *grain) {
	RStrBuf *sb = r_strbuf_new (run_tools? "-r": "");
	if (decompiler) {
		r_strbuf_appendf (sb, "%s-d %s", r_strbuf_is_empty (sb)? "": " ", decompiler);
	}
	if (grain) {
		r_strbuf_appendf (sb, "%s-g %s", r_strbuf_is_empty (sb)? "": " ", grain);
	}
	if (r_strbuf_is_empty (sb)) {
		r_strbuf_set (sb, "-");
	}
	return r_strbuf_drain (sb);
}

static bool r2cli_str_eq(const char *a, const char *b) {
	return (a && b)? !strcmp (a, b): a == b;
}

static bool r2cli_load_catalog(R2Cli *cli) {
	ServerState ss = {
		.enable_run_command_tool = cli->run_tools,
	};
	cli->catalog_buf = tools_build_catalog_json (&ss, NULL, 4096);
	cli->catalog = cli->catalog_buf? r_json_parse (cli->catalog_buf): NULL;
	return cli->catalog != NULL;
}

static const RJson *r2cli_tools(const R2Cli *cli) {
	const RJson *tools = r_json_get (cli->catalog, "tools");
	return (tools && tools->type == R_JSON_ARRAY)? tools: NULL;
}

static const RJson *r2cli_tool(const R2Cli *cli, const char *name) {
	const RJson *tools = r2cli_tools (cli);
	const RJson *tool;
	for (tool = tools? tools->children.first: NULL; tool; tool = tool->next) {
		const char *tool_name = r_json_get_str (tool, "name");
		if (tool_name && !strcmp (tool_name, name)) {
			return tool;
		}
	}
	return NULL;
}

// Split "summary <think>hint</think>" descriptions into owned summary and hint
static char *r2cli_description(const RJson *tool, char **hint) {
	const char *desc = r_json_get_str (tool, "description");
	char *summary = strdup (desc? desc: "");
	char *think = strstr (summary, "<think>");
	if (hint) {
		*hint = NULL;
	}
	if (think) {
		if (hint) {
			char *end = strstr (think, "</think>");
			*hint = end? r_str_ndup (think + 7, end - think - 7): strdup (think + 7);
			r_str_trim (*hint);
		}
		*think = 0;
	}
	r_str_trim (summary);
	return summary;
}

static bool r2cli_param_required(const RJson *schema, const char *name) {
	const RJson *required = r_json_get (schema, "required");
	const RJson *item;
	for (item = (required && required->type == R_JSON_ARRAY)? required->children.first: NULL; item; item = item->next) {
		if (item->type == R_JSON_STRING && !strcmp (item->str_value, name)) {
			return true;
		}
	}
	return false;
}

static const RJson *r2cli_params(const RJson *tool) {
	const RJson *schema = r_json_get (tool, "inputSchema");
	const RJson *props = schema? r_json_get (schema, "properties"): NULL;
	return (props && props->type == R_JSON_OBJECT)? props: NULL;
}

static void r2cli_help(R2Cli *cli) {
	r2cli_usage ();
	printf ("\n"
		"Analyze binaries with radare2 from the shell. Each call runs one r2mcp tool\n"
		"in a background session, so the open file, analysis, renames and comments\n"
		"persist between calls. A session exits after %d seconds without calls.\n"
		"\n"
		"Workflow:\n"
		"  r2cli open_file file_path=/path/to/binary\n"
		"  r2cli analyze level=2\n"
		"  r2cli list_functions filter=main\n"
		"  r2cli decompile_function address=main\n"
		"  r2cli xrefs_to address=sym.imp.strcpy\n"
		"  r2cli rename_function address=0x100003f00 name=parse_header\n"
		"  r2cli stop\n"
		"\n"
		"Arguments:\n"
		"  Pass parameters as key=value (quote values with spaces). A bare key sets a\n"
		"  boolean parameter to true. Addresses accept radare2 expressions such as\n"
		"  0x401000, main, sym.imp.printf or main+0x10. Relative file paths are\n"
		"  resolved against the current directory.\n"
		"\n"
		"Options:\n"
		"  -d name     decompiler to use (eg. pdg for r2ghidra; default: pdc)\n"
		"  -g grain    permissions allowed in the radare2 sandbox (default: socket);\n"
		"              -g all disables it, eg. for decompilers that run tools like pdw\n"
		"  -h          show this help (or `r2cli <tool> -h` for one tool)\n"
		"  -j          print the raw JSON-RPC response instead of text\n"
		"  -r          enable the run_* tools (raw radare2 commands and scripts)\n"
		"  -s session  session name (default: $R2CLI_SESSION or \"" R2CLI_DEFAULT_SESSION "\");\n"
		"              use one per binary or per agent working in parallel\n"
		"  -v          show version\n"
		"  -d, -g and -r apply when a session starts and stay until `r2cli stop`.\n"
		"\n"
		"Commands:\n"
		"  help [tool] show this help, or the parameters of one tool\n"
		"  status      list sessions with their state and open file\n"
		"  stop        stop the session (closing the file and discarding changes)\n"
		"\n"
		"Exit status: 0 ok, 1 tool error, 2 usage error, 3 session error.\n"
		"\n"
		"Tools (run `r2cli help <tool>` for parameters):\n",
		cli->idle_timeout);
	const RJson *tools = r2cli_tools (cli);
	const RJson *tool;
	size_t width = 0;
	for (tool = tools? tools->children.first: NULL; tool; tool = tool->next) {
		const char *name = r_json_get_str (tool, "name");
		width = R_MAX (width, name? strlen (name): 0);
	}
	for (tool = tools? tools->children.first: NULL; tool; tool = tool->next) {
		char *summary = r2cli_description (tool, NULL);
		printf ("  %-*s  %s\n", (int)width, r_json_get_str (tool, "name"), summary);
		free (summary);
	}
}

static const char *r2cli_param_placeholder(const char *name, const char *type) {
	if (!strcmp (name, "address")) {
		return "expr";
	}
	if (!strcmp (type, "boolean")) {
		return "true|false";
	}
	if (!strcmp (type, "integer") || !strcmp (type, "number")) {
		return "n";
	}
	return type;
}

static void r2cli_tool_help(const RJson *tool) {
	const char *name = r_json_get_str (tool, "name");
	const RJson *schema = r_json_get (tool, "inputSchema");
	const RJson *params = r2cli_params (tool);
	const RJson *param;
	size_t width = 0;
	char *hint = NULL;
	char *summary = r2cli_description (tool, &hint);
	printf ("Usage: r2cli %s", name);
	for (param = params? params->children.first: NULL; param; param = param->next) {
		const char *type = r_json_get_str (param, "type");
		const char *placeholder = r2cli_param_placeholder (param->key, type? type: "string");
		bool required = r2cli_param_required (schema, param->key);
		printf (required? " %s=<%s>": " [%s=<%s>]", param->key, placeholder);
		width = R_MAX (width, strlen (param->key));
	}
	printf ("\n\n%s\n", summary);
	if (hint) {
		printf ("Hint: %s\n", hint);
	}
	if (params && params->children.first) {
		printf ("\nParameters:\n");
		for (param = params->children.first; param; param = param->next) {
			const char *type = r_json_get_str (param, "type");
			const char *desc = r_json_get_str (param, "description");
			bool required = r2cli_param_required (schema, param->key);
			printf ("  %-*s  %-7s  %s%s\n", (int)width, param->key, type? type: "string",
				required? "(required) ": "", desc? desc: "");
		}
	} else {
		printf ("\nThis tool takes no parameters.\n");
	}
	free (summary);
	free (hint);
}

static bool r2cli_is_decimal(const char *s) {
	const char *p = s;
	if (*p == '-' || *p == '+') {
		p++;
	}
	if (!*p) {
		return false;
	}
	for (; *p; p++) {
		if (!isdigit ((ut8)*p)) {
			return false;
		}
	}
	return true;
}

static bool r2cli_is_path_param(const char *key) {
	return !strcmp (key, "file_path") || !strcmp (key, "path");
}

// Convert key=value words into a JSON arguments object using the tool schema
static char *r2cli_build_args(const RJson *tool, int argc, const char **argv, char **error) {
	const char *tool_name = r_json_get_str (tool, "name");
	const RJson *params = r2cli_params (tool);
	PJ *pj = pj_new ();
	int i;
	pj_o (pj);
	for (i = 0; i < argc; i++) {
		const char *eq = strchr (argv[i], '=');
		char *key = eq? r_str_ndup (argv[i], eq - argv[i]): strdup (argv[i]);
		const char *value = eq? eq + 1: NULL;
		const RJson *param = params? r_json_get (params, key): NULL;
		const char *type = param? r_json_get_str (param, "type"): NULL;
		if (!param) {
			*error = r_str_newf ("unknown parameter '%s' for %s; run `r2cli help %s`", key, tool_name, tool_name);
			free (key);
			pj_free (pj);
			return NULL;
		}
		if (!type) {
			type = "string";
		}
		if (!value) {
			if (strcmp (type, "boolean")) {
				*error = r_str_newf ("expected %s=<value>; run `r2cli help %s`", key, tool_name);
				free (key);
				pj_free (pj);
				return NULL;
			}
			value = "true";
		}
		if (!strcmp (type, "boolean")) {
			if (!r_str_is_bool (value)) {
				*error = r_str_newf ("parameter '%s' expects true or false, got '%s'", key, value);
				free (key);
				pj_free (pj);
				return NULL;
			}
			pj_kb (pj, key, r_str_is_true (value));
		} else if ((!strcmp (type, "integer") || !strcmp (type, "number")) && r2cli_is_decimal (value)) {
			pj_kN (pj, key, strtoll (value, NULL, 10));
		} else if (r2cli_is_path_param (key) && *value && *value != '/' && !strstr (value, "://")) {
			char *abspath = r_file_abspath (value);
			pj_ks (pj, key, abspath? abspath: value);
			free (abspath);
		} else {
			pj_ks (pj, key, value);
		}
		free (key);
	}
	pj_end (pj);
	return pj_drain (pj);
}

static char *r2cli_url(const R2Cli *cli) {
	return r_str_newf ("http://127.0.0.1:%d/", cli->port);
}

static char *r2cli_http(const R2Cli *cli, const char *body, int *code) {
	char *url = r2cli_url (cli);
	char *auth = r_str_newf ("Authorization: Bearer %s", cli->token);
	const char *headers[] = { auth, "Content-Type: application/json", NULL };
	int len = 0;
	*code = 0;
	char *res = body? r_socket_http_post (url, headers, body, code, &len): r_socket_http_get (url, headers, code, &len);
	free (auth);
	free (url);
	return res;
}

static bool r2cli_pid_alive(int pid) {
	return pid > 0 && (kill (pid, 0) == 0 || errno == EPERM);
}

static bool r2cli_server_alive(const R2Cli *cli) {
	if (!r2cli_pid_alive (cli->pid) || cli->port <= 0 || !cli->token) {
		return false;
	}
	int code = 0;
	// Connection failures are expected here; keep r_socket quiet
	r_log_set_quiet (true);
	char *res = r2cli_http (cli, NULL, &code);
	r_log_set_quiet (false);
	bool ok = code == 200 && res && strstr (res, "\"r2mcp\"");
	free (res);
	return ok;
}

static void r2cli_state_reset(R2Cli *cli) {
	cli->pid = 0;
	cli->port = 0;
	R_FREE (cli->token);
	R_FREE (cli->file);
	R_FREE (cli->state_decompiler);
	R_FREE (cli->state_grain);
	cli->state_run_tools = false;
}

static bool r2cli_state_read_path(R2Cli *cli, const char *path) {
	r2cli_state_reset (cli);
	char *buf = r_file_slurp (path, NULL);
	RJson *json = buf? r_json_parse (buf): NULL;
	bool ok = false;
	if (json && json->type == R_JSON_OBJECT) {
		const char *token = r_json_get_str (json, "token");
		const char *file = r_json_get_str (json, "file");
		const char *decompiler = r_json_get_str (json, "decompiler");
		const char *grain = r_json_get_str (json, "grain");
		const RJson *run_tools = r_json_get (json, "run_tools");
		cli->pid = (int)r_json_get_num (json, "pid");
		cli->port = (int)r_json_get_num (json, "port");
		cli->token = token? strdup (token): NULL;
		cli->file = R_STR_ISNOTEMPTY (file)? strdup (file): NULL;
		cli->state_decompiler = R_STR_ISNOTEMPTY (decompiler)? strdup (decompiler): NULL;
		cli->state_grain = R_STR_ISNOTEMPTY (grain)? strdup (grain): NULL;
		cli->state_run_tools = run_tools && run_tools->type == R_JSON_BOOLEAN && run_tools->num.u_value;
		ok = cli->pid > 0 && cli->port > 0 && cli->token;
	}
	r_json_free (json);
	free (buf);
	return ok;
}

static bool r2cli_state_write(const R2Cli *cli) {
	PJ *pj = pj_new ();
	pj_o (pj);
	pj_kn (pj, "pid", cli->pid);
	pj_kn (pj, "port", cli->port);
	pj_ks (pj, "token", cli->token);
	pj_kb (pj, "run_tools", cli->run_tools);
	pj_ks (pj, "decompiler", cli->decompiler? cli->decompiler: "");
	pj_ks (pj, "grain", cli->grain? cli->grain: "");
	pj_ks (pj, "file", cli->file? cli->file: "");
	pj_end (pj);
	char *json = pj_drain (pj);
	char *tmp = r_str_newf ("%s.tmp", cli->state_path);
	bool ok = false;
	int fd = open (tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if (fd != -1) {
		size_t len = strlen (json);
		ok = write (fd, json, len) == (ssize_t)len;
		ok &= close (fd) == 0;
		ok = ok && rename (tmp, cli->state_path) == 0;
		if (!ok) {
			unlink (tmp);
		}
	}
	free (tmp);
	free (json);
	return ok;
}

static bool r2cli_lock(R2Cli *cli) {
	char *path = r_str_newf ("%s/%s.lock", cli->dir, cli->session);
	cli->lock_fd = open (path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
	free (path);
	if (cli->lock_fd == -1) {
		return false;
	}
	struct flock lock = { .l_type = F_WRLCK, .l_whence = SEEK_SET };
	while (fcntl (cli->lock_fd, F_SETLKW, &lock) == -1) {
		if (errno != EINTR) {
			close (cli->lock_fd);
			cli->lock_fd = -1;
			return false;
		}
	}
	return true;
}

static void r2cli_unlock(R2Cli *cli) {
	if (cli->lock_fd != -1) {
		// closing the descriptor releases the fcntl lock
		close (cli->lock_fd);
		cli->lock_fd = -1;
	}
}

static int r2cli_free_port(void) {
	struct sockaddr_in addr = { 0 };
	socklen_t len = sizeof (addr);
	int port = -1;
	int fd = socket (AF_INET, SOCK_STREAM, 0);
	if (fd == -1) {
		return -1;
	}
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl (0x7f000001); // 127.0.0.1
	if (bind (fd, (struct sockaddr *)&addr, sizeof (addr)) == 0 && getsockname (fd, (struct sockaddr *)&addr, &len) == 0) {
		port = ntohs (addr.sin_port);
	}
	close (fd);
	return port;
}

static char *r2cli_self_path(const char *argv0) {
	if (strchr (argv0, '/')) {
		return r_file_abspath (argv0);
	}
	return r_file_path (argv0);
}

static bool r2cli_spawn(R2Cli *cli) {
	char *self = r2cli_self_path (cli->argv0);
	if (!self || !r_file_exists (self)) {
		R_LOG_ERROR ("cannot find the r2mcp executable (%s)", cli->argv0);
		free (self);
		return false;
	}
	char *bind = r_str_newf ("127.0.0.1:%d", cli->port);
	char *idle = r_str_newf ("%d", cli->idle_timeout);
	char *log_path = r_str_newf ("%s/%s.log", cli->dir, cli->session);
	const char *args[16];
	int n = 0;
	args[n++] = "r2mcp";
	args[n++] = "-N";
	args[n++] = "-H";
	args[n++] = bind;
	args[n++] = "-I";
	args[n++] = idle;
	if (cli->run_tools) {
		args[n++] = "-r";
	}
	if (cli->decompiler) {
		args[n++] = "-d";
		args[n++] = cli->decompiler;
	}
	if (cli->grain) {
		args[n++] = "-g";
		args[n++] = cli->grain;
	}
	args[n] = NULL;
	fflush (stdout);
	fflush (stderr);
	pid_t pid = fork ();
	if (pid == 0) {
		int null_fd = open ("/dev/null", O_RDONLY);
		int log_fd = open (log_path, O_WRONLY | O_CREAT | O_APPEND, 0600);
		setsid ();
		if (null_fd != -1) {
			dup2 (null_fd, STDIN_FILENO);
		}
		if (log_fd != -1) {
			dup2 (log_fd, STDOUT_FILENO);
			dup2 (log_fd, STDERR_FILENO);
		}
		setenv ("R2MCP_AUTH_TOKEN", cli->token, 1);
		execv (self, (char *const *)args);
		_exit (127);
	}
	free (self);
	free (bind);
	free (idle);
	if (pid == -1) {
		R_LOG_ERROR ("fork failed: %s", strerror (errno));
		free (log_path);
		return false;
	}
	cli->pid = pid;
	ut64 deadline = r_time_now_mono () + (ut64)R2CLI_START_TIMEOUT_MS * 1000;
	while (r_time_now_mono () < deadline) {
		int status;
		if (waitpid (pid, &status, WNOHANG) == pid) {
			R_LOG_ERROR ("session server exited during startup; see %s", log_path);
			cli->pid = 0;
			free (log_path);
			return false;
		}
		if (r2cli_server_alive (cli)) {
			free (log_path);
			return true;
		}
		r_sys_usleep (50000);
	}
	R_LOG_ERROR ("session server did not start in time; see %s", log_path);
	kill (pid, SIGTERM);
	cli->pid = 0;
	free (log_path);
	return false;
}

static bool r2cli_session_live(R2Cli *cli) {
	return r2cli_state_read_path (cli, cli->state_path) && r2cli_server_alive (cli);
}

static void r2cli_use_session_mode(R2Cli *cli) {
	cli->run_tools = cli->state_run_tools;
	free (cli->decompiler);
	cli->decompiler = cli->state_decompiler? strdup (cli->state_decompiler): NULL;
	free (cli->grain);
	cli->grain = cli->state_grain? strdup (cli->state_grain): NULL;
}

// A running session keeps the -r/-d/-g settings it was started with
static void r2cli_session_adopt(R2Cli *cli) {
	bool same_mode = cli->run_tools == cli->state_run_tools
		&& r2cli_str_eq (cli->decompiler, cli->state_decompiler)
		&& r2cli_str_eq (cli->grain, cli->state_grain);
	if (cli->mode_given && !same_mode) {
		char *flags = r2cli_flags (cli->state_run_tools, cli->state_decompiler, cli->state_grain);
		R_LOG_WARN ("session '%s' is running with flags '%s'; run `r2cli -s %s stop` first to change them",
			cli->session, flags, cli->session);
		free (flags);
	}
	r2cli_use_session_mode (cli);
}

// Connect to the session server, starting one when none is running
static int r2cli_session_ensure(R2Cli *cli) {
	if (!r2cli_lock (cli)) {
		R_LOG_ERROR ("cannot lock session '%s' in %s", cli->session, cli->dir);
		return R2CLI_SESSION_ERROR;
	}
	if (r2cli_session_live (cli)) {
		r2cli_use_session_mode (cli);
		return R2CLI_OK;
	}
	char *lost_file = cli->file? strdup (cli->file): NULL;
	r2cli_state_reset (cli);
	cli->token = r2mcp_auth_token_random ();
	cli->port = r2cli_free_port ();
	if (!cli->token || cli->port <= 0 || !r2cli_spawn (cli)) {
		free (lost_file);
		r2cli_unlock (cli);
		return R2CLI_SESSION_ERROR;
	}
	if (!r2cli_state_write (cli)) {
		R_LOG_ERROR ("cannot write %s", cli->state_path);
	}
	if (lost_file) {
		fprintf (stderr, "r2cli: session '%s' had expired; started a new one (pid %d). Open %s again.\n", cli->session, cli->pid, lost_file);
	} else {
		fprintf (stderr, "r2cli: started session '%s' (pid %d)\n", cli->session, cli->pid);
	}
	free (lost_file);
	return R2CLI_OK;
}

static int r2cli_print_response(const R2Cli *cli, const char *res) {
	if (cli->json_output) {
		printf ("%s\n", res);
	}
	RJson *json = r_json_parsedup (res);
	if (!json || json->type != R_JSON_OBJECT) {
		R_LOG_ERROR ("invalid response from session server");
		r_json_free (json);
		return R2CLI_SESSION_ERROR;
	}
	const RJson *error = r_json_get (json, "error");
	if (error) {
		const char *message = r_json_get_str (error, "message");
		if (!cli->json_output) {
			fprintf (stderr, "r2cli: %s\n", message? message: "tool call failed");
		}
		r_json_free (json);
		return R2CLI_TOOL_ERROR;
	}
	const RJson *result = r_json_get (json, "result");
	const RJson *is_error = result? r_json_get (result, "isError"): NULL;
	bool failed = is_error && is_error->type == R_JSON_BOOLEAN && is_error->num.u_value;
	if (!cli->json_output) {
		const RJson *content = result? r_json_get (result, "content"): NULL;
		const RJson *block;
		FILE *out = failed? stderr: stdout;
		for (block = (content && content->type == R_JSON_ARRAY)? content->children.first: NULL; block; block = block->next) {
			const char *text = r_json_get_str (block, "text");
			if (text) {
				size_t len = strlen (text);
				fprintf (out, (len && text[len - 1] == '\n')? "%s": "%s\n", text);
			}
		}
	}
	r_json_free (json);
	return failed? R2CLI_TOOL_ERROR: R2CLI_OK;
}

// Remember which file is open so `status` and expired sessions can report it
static void r2cli_track_file(R2Cli *cli, const char *tool_name, const char *args_json, const char *res) {
	bool opened = !strcmp (tool_name, "open_file") && strstr (res, "opened successfully");
	bool closed = !strcmp (tool_name, "close_file");
	if (!opened && !closed) {
		return;
	}
	free (cli->file);
	cli->file = NULL;
	if (opened) {
		RJson *args = r_json_parsedup (args_json);
		const char *path = args? r_json_get_str (args, "file_path"): NULL;
		cli->file = path? strdup (path): NULL;
		r_json_free (args);
	}
	r2cli_state_write (cli);
}

static void r2cli_unknown_tool(const R2Cli *cli, const char *tool_name) {
	const char *hint = (!cli->run_tools && r_str_startswith (tool_name, "run_"))? " (run_* tools need -r)": "";
	fprintf (stderr, "r2cli: unknown tool '%s'%s; run `r2cli help` to list tools\n", tool_name, hint);
}

static int r2cli_call(R2Cli *cli, const char *tool_name, int argc, const char **argv) {
	const RJson *tool = r2cli_tool (cli, tool_name);
	int i;
	if (!tool) {
		r2cli_unknown_tool (cli, tool_name);
		return R2CLI_USAGE_ERROR;
	}
	for (i = 0; i < argc; i++) {
		if (!strcmp (argv[i], "-h") || !strcmp (argv[i], "--help")) {
			r2cli_tool_help (tool);
			return R2CLI_OK;
		}
	}
	char *error = NULL;
	char *args_json = r2cli_build_args (tool, argc, argv, &error);
	if (!args_json) {
		fprintf (stderr, "r2cli: %s\n", error);
		free (error);
		return R2CLI_USAGE_ERROR;
	}
	int rc = r2cli_session_ensure (cli);
	if (rc != R2CLI_OK) {
		free (args_json);
		return rc;
	}
	PJ *pj = pj_new ();
	pj_o (pj);
	pj_ks (pj, "jsonrpc", "2.0");
	pj_kn (pj, "id", 1);
	pj_ks (pj, "method", "tools/call");
	pj_k (pj, "params");
	pj_o (pj);
	pj_ks (pj, "name", tool_name);
	pj_k (pj, "arguments");
	pj_raw (pj, args_json);
	pj_end (pj);
	pj_end (pj);
	char *body = pj_drain (pj);
	// Keep the lock only while the server is started, not during the call
	r2cli_unlock (cli);
	int code = 0;
	char *res = r2cli_http (cli, body, &code);
	free (body);
	if (!res || code != 200) {
		R_LOG_ERROR ("session '%s' did not answer (HTTP %d)", cli->session, code);
		rc = R2CLI_SESSION_ERROR;
	} else {
		rc = r2cli_print_response (cli, res);
		if (rc == R2CLI_OK && r2cli_lock (cli)) {
			r2cli_track_file (cli, tool_name, args_json, res);
			r2cli_unlock (cli);
		}
	}
	free (res);
	free (args_json);
	return rc;
}

static int r2cli_stop(R2Cli *cli) {
	if (!r2cli_lock (cli)) {
		R_LOG_ERROR ("cannot lock session '%s' in %s", cli->session, cli->dir);
		return R2CLI_SESSION_ERROR;
	}
	bool known = r2cli_state_read_path (cli, cli->state_path);
	if (known && r2cli_server_alive (cli)) {
		int i;
		kill (cli->pid, SIGTERM);
		for (i = 0; i < 60 && r2cli_pid_alive (cli->pid); i++) {
			r_sys_usleep (50000);
		}
		if (r2cli_pid_alive (cli->pid)) {
			kill (cli->pid, SIGKILL);
		}
		printf ("Stopped session '%s'\n", cli->session);
	} else {
		printf ("No session '%s' is running\n", cli->session);
	}
	r_file_rm (cli->state_path);
	r2cli_unlock (cli);
	return R2CLI_OK;
}

static int r2cli_status(R2Cli *cli) {
	RList *files = r_sys_dir (cli->dir);
	RListIter *iter;
	const char *name;
	bool any = false;
	r_list_sort (files, (RListComparator)strcmp);
	r_list_foreach (files, iter, name) {
		if (!r_str_endswith (name, ".json")) {
			continue;
		}
		char *session = r_str_ndup (name, strlen (name) - 5);
		char *path = r_str_newf ("%s/%s", cli->dir, name);
		bool known = r2cli_state_read_path (cli, path);
		if (known && !r2cli_pid_alive (cli->pid)) {
			r_file_rm (path);
		} else if (known && r2cli_server_alive (cli)) {
			char *flags = r2cli_flags (cli->state_run_tools, cli->state_decompiler, cli->state_grain);
			printf ("%s\tpid=%d\tflags=%s\tfile=%s\n", session, cli->pid, flags, cli->file? cli->file: "-");
			free (flags);
			any = true;
		}
		free (path);
		free (session);
	}
	r_list_free (files);
	if (!any) {
		printf ("No sessions running\n");
	}
	return R2CLI_OK;
}

static bool r2cli_init_dir(R2Cli *cli) {
	char *dir = r_sys_getenv ("R2CLI_DIR");
	if (R_STR_ISEMPTY (dir)) {
		free (dir);
		dir = r_xdg_cachedir ("r2cli");
	}
	if (!dir || !r_sys_mkdirp (dir) || chmod (dir, 0700) != 0) {
		R_LOG_ERROR ("cannot create the session directory %s", dir? dir: "(unknown)");
		free (dir);
		return false;
	}
	cli->dir = dir;
	cli->state_path = r_str_newf ("%s/%s.json", dir, cli->session);
	return true;
}

int r2cli_main(int argc, const char **argv) {
	R2Cli cli = { .argv0 = argv[0], .lock_fd = -1, .idle_timeout = R2CLI_DEFAULT_IDLE };
	char *env_session = r_sys_getenv ("R2CLI_SESSION");
	char *env_idle = r_sys_getenv ("R2CLI_IDLE");
	bool show_help = false;
	int rc = R2CLI_OK;
	RGetopt opt;
	int c;
	cli.session = R_STR_ISNOTEMPTY (env_session)? env_session: R2CLI_DEFAULT_SESSION;
	if (R_STR_ISNOTEMPTY (env_idle) && atoi (env_idle) > 0) {
		cli.idle_timeout = atoi (env_idle);
	}
	r_log_set_level (R_LOG_LEVEL_WARN);
	r_getopt_init (&opt, argc, argv, "d:g:hjrs:v");
	while ((c = r_getopt_next (&opt)) != -1) {
		switch (c) {
		case 'd':
			free (cli.decompiler);
			cli.decompiler = strdup (opt.arg);
			cli.mode_given = true;
			break;
		case 'g': {
			ut32 mask = 0;
			if (!r_sandbox_grain_parse (opt.arg, &mask)) {
				fprintf (stderr, "r2cli: invalid sandbox grain '%s'; see `r2 -e cfg.sandbox.grain=?`\n", opt.arg);
				rc = R2CLI_USAGE_ERROR;
				goto done;
			}
			free (cli.grain);
			cli.grain = strdup (opt.arg);
			cli.mode_given = true;
			break;
		}
		case 'h':
			show_help = true;
			break;
		case 'j':
			cli.json_output = true;
			break;
		case 'r':
			cli.run_tools = true;
			cli.mode_given = true;
			break;
		case 's':
			cli.session = opt.arg;
			break;
		case 'v':
			r2mcp_version ();
			goto done;
		default:
			r2cli_usage ();
			rc = R2CLI_USAGE_ERROR;
			goto done;
		}
	}
	if (!r2cli_session_name_valid (cli.session)) {
		fprintf (stderr, "r2cli: invalid session name '%s' (use letters, digits, '_', '-' and '.')\n", cli.session);
		rc = R2CLI_USAGE_ERROR;
		goto done;
	}
	const char *command = opt.ind < argc? argv[opt.ind]: NULL;
	bool session_command = command && (!strcmp (command, "stop") || !strcmp (command, "status"));
	bool have_dir = r2cli_init_dir (&cli);
	if (session_command && !have_dir) {
		rc = R2CLI_SESSION_ERROR;
		goto done;
	}
	if (have_dir && !session_command && r2cli_session_live (&cli)) {
		r2cli_session_adopt (&cli);
	}
	if (!r2cli_load_catalog (&cli)) {
		R_LOG_ERROR ("cannot build the tool catalog");
		rc = R2CLI_USAGE_ERROR;
		goto done;
	}
	if (show_help || !command || !strcmp (command, "help")) {
		const char *topic = (command && opt.ind + 1 < argc)? argv[opt.ind + 1]: NULL;
		const RJson *tool = topic? r2cli_tool (&cli, topic): NULL;
		if (topic && !tool) {
			r2cli_unknown_tool (&cli, topic);
			rc = R2CLI_USAGE_ERROR;
		} else if (tool) {
			r2cli_tool_help (tool);
		} else {
			r2cli_help (&cli);
			rc = command || show_help? R2CLI_OK: R2CLI_USAGE_ERROR;
		}
		goto done;
	}
	if (!have_dir) {
		rc = R2CLI_SESSION_ERROR;
		goto done;
	}
	if (!strcmp (command, "stop")) {
		rc = r2cli_stop (&cli);
	} else if (!strcmp (command, "status")) {
		rc = r2cli_status (&cli);
	} else {
		signal (SIGPIPE, SIG_IGN);
		rc = r2cli_call (&cli, command, argc - opt.ind - 1, argv + opt.ind + 1);
	}
done:
	r2cli_unlock (&cli);
	r2cli_state_reset (&cli);
	free (cli.decompiler);
	free (cli.grain);
	r_json_free (cli.catalog);
	free (cli.catalog_buf);
	free (cli.state_path);
	free (cli.dir);
	free (env_session);
	free (env_idle);
	return rc;
}

#else

int r2cli_main(int argc, const char **argv) {
	(void)argc;
	(void)argv;
	R_LOG_ERROR ("r2cli is only available on Unix systems");
	return 3;
}

#endif
