# vhs tape for the README GIF.  Re-record: make lab-up && make demo-gif
Output docs/demo.gif

Set Shell "bash"
Set FontSize 13
Set Width 1400
Set Height 860
Set Padding 18
Set TypingSpeed 35ms
Set Theme "Dracula"

Hide
Type "export PS1='$ ' && ./lab/bootstrap.sh >/dev/null && ./bin/keyrot scan --all >/dev/null && clear" Enter
Sleep 4s
Show

Type "# 1. audit every vendor endpoint against key policy" Enter
Type "./bin/keyrot audit" Enter
Sleep 5s

Type "clear" Enter
Type "# 2. a transfer job hits vendor-a every 50ms while we rotate the whole fleet" Enter
Type "(./bin/keyrot transfer --host vendor-a --duration 8s --interval 50ms > .keyrot/job.log 2>&1 &)" Enter
Sleep 500ms
Type "./bin/keyrot rotate --all --concurrency 2 | grep -v '^  \(old\|new\) key'" Enter
Sleep 7s

Type "sleep 2; tail -1 .keyrot/job.log   # zero failed transfers across the key swap" Enter
Sleep 6s

Type "clear" Enter
Type "# 3. KPI report" Enter
Type "./bin/keyrot report -o report.html" Enter
Sleep 4s
