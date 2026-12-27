# Written by `ownerssecret setup`. Claude Code runs this before every Bash command (CLAUDE_ENV_FILE). A hook cannot change the result
# of a failed command, so its output file is masked here, before Claude Code reads it; the exit code stays as it was.
_os_py=@PYTHON@ _os_dir=@FOLDER@ _os_out=$(readlink /proc/$$/fd/1)
trap '_os_rc=$?; [ $_os_rc = 0 ] || case "$_os_out" in
  */tasks/*.output) timeout 12 "$_os_py" -I -m ownerssecret file "$_os_dir" "$_os_out" 2>/dev/null || echo "[secret mask: output withheld, masking failed]" > "$_os_out" ;;
  *) echo "[exit code $_os_rc]"; _os_rc=0 ;;
esac; exit $_os_rc' EXIT
