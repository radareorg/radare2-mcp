#!/bin/sh
set -eu

echo "== Build =="
make -C src all -j > /dev/null

BIN="src/r2mcp"

echo "== List tools =="
${BIN} -t | sed -n '1,10p'
OUT=$(${BIN} -t)
if printf '%s\n' "$OUT" | grep -q '^run_command[[:space:]]'; then
	echo "run_command must stay hidden without -r"
	exit 1
fi
OUT=$(${BIN} -rt)
printf '%s\n' "$OUT" | grep -E -q '^run_command[[:space:]]+[A-Z]*X[A-Z]*[[:space:]]'

echo "== Help + list tools =="
for args in "-ht" "-th" "-t -h" "-h -t"; do
	OUT=$(${BIN} $args)
	printf '%s\n' "$OUT" | grep -q "Tool mode flags"
	printf '%s\n' "$OUT" | grep -q "M mini"
	printf '%s\n' "$OUT" | grep -q "S sessions"
	printf '%s\n' "$OUT" | grep -q "X exec"
	if printf '%s\n' "$OUT" | grep -q "Available tools for selected mode:"; then
		echo "-ht must not list the selected-mode tools"
		exit 1
	fi
	if printf '%s\n' "$OUT" | grep -q "name[[:space:]]*modes[[:space:]]*description"; then
		echo "-ht must not print the tools table"
		exit 1
	fi
	if printf '%s\n' "$OUT" | grep -q "Tools by mode:"; then
		echo "-ht must not list tools by mode"
		exit 1
	fi
done

echo "== HTTP bind address validation =="
set +e
${BIN} -H 192.0.2.1:8765 > /dev/null 2>&1
STATUS=$?
set -e
if [ "${STATUS}" -eq 0 ]; then
	echo "unsupported HTTP bind address must fail"
	exit 1
fi

echo "== DSL: open_file + listFunctions (no -p) =="
${BIN} -T 'open_file file_path="/bin/ls"; list_functions only_named=true; close_file' 2>&1 | sed -n '1,8p'

echo "== DSL: unquoted value and multiple tools =="
${BIN} -T 'open_file file_path=/bin/ls; show_headers; get_current_address; close_file' 2>&1 | sed -n '1,12p'

echo "== DSL REPL: shared state and quit =="
OUT=$(printf '%s\n' 'open_file file_path="/bin/ls"' 'get_current_address; close_file' 'quit' 'after_quit' | ${BIN} -nN -TT 2>&1)
printf '%s\n' "$OUT" | grep -Fq '[DSL] get_current_address -> {"content":'
printf '%s\n' "$OUT" | grep -Fq 'File closed successfully.'
if printf '%s\n' "$OUT" | grep -Eq 'after_quit|r2mcp> '; then
	echo "DSL REPL must stop at quit and omit prompts for piped input"
	exit 1
fi

echo "== DSL REPL: final line at EOF =="
OUT=$(printf '%s' 'get_current_address' | ${BIN} -nN -TT 2>&1)
printf '%s\n' "$OUT" | grep -Fq '[DSL] get_current_address ->'

echo "== DSL: separate argument T stays a one-shot test =="
OUT=$(${BIN} -nN -T T < /dev/null 2>&1)
printf '%s\n' "$OUT" | grep -Fq '[DSL] T ->'

echo "== DSL: list_methods command prefix =="
OUT=$(${BIN} -T 'open_file file_path=/bin/ls; list_methods classname=main; close_file' 2>&1)
if printf '%s\n' "$OUT" | grep -F -q "Invalid command '''ic"; then
	echo "list_methods generated a malformed non-Frida command"
	exit 1
fi

echo "== DSL: ensure error when missing open_file =="
set +e
${BIN} -T 'list_functions only_named=true' 2>&1 | grep -q "open_file"
STATUS=$?
set -e
if [ "${STATUS}" -eq 0 ]; then
	echo "(expected) tool enforces open_file first"
else
	echo "(warning) missing expected open_file hint"
fi

echo "== r2cli session =="
R2CLI="$(pwd)/src/r2cli"
R2CLI_DIR=$(mktemp -d)
export R2CLI_DIR
export R2CLI_IDLE=60
trap '"${R2CLI}" -s t1 stop > /dev/null 2>&1; "${R2CLI}" -s t2 stop > /dev/null 2>&1; rm -rf "${R2CLI_DIR}"' EXIT
${R2CLI} -s t1 open_file file_path=hex://90c3 arch=x86 bits=64 2>/dev/null | grep -q "File opened successfully"
OUT=$(${R2CLI} -s t1 disassemble address=0 num_instructions=2)
printf '%s\n' "$OUT" | grep -q "nop"
printf '%s\n' "$OUT" | grep -q "ret"
${R2CLI} -s t2 calculate expression=1 > /dev/null 2>&1 && exit 1
${R2CLI} -s t1 calculate expression=0x10+2 | grep -q "^0x12$"
${R2CLI} status | grep -q "^t1	.*file=hex://90c3"
OUT=$(${R2CLI} -s t1 -r calculate expression=1 2>&1)
printf '%s\n' "$OUT" | grep -q "running with flags"
T1_PID=$(sed -E 's/.*"pid":([0-9]+).*/\1/' "${R2CLI_DIR}/t1.json")
${R2CLI} -s t1 stop | grep -q "Stopped session 't1'"
if kill -0 "${T1_PID}" 2>/dev/null; then
	echo "r2cli stop left the session server running"
	exit 1
fi
${R2CLI} -s t1 stop | grep -q "No session 't1' is running"

echo "== OK =="
