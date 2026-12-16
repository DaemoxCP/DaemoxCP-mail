# Values out of the shell's text

Created by Pietro Giuseppe D'Amico.

## The problem

The panel gives 667 scripts to `sh -c` (`UpdateManager.sh`, `UpdateManager.ok`, `Shell.runShell`, `"sh", "-c"`):
a pipe, a redirect or a glob needs the shell. On 16/12/2026 in 358 of them a value was pasted into the shell's
text: a package's name, a path, a regular expression, a list of files.

    UpdateManager.sh("pkg query %v " + pkg, 20)

Each of those values is checked before (`isValidName`, `validDovecotPath`, a fixed table), and none is known to
be wrong today. But the check and the line are in two places: the line is safe only as long as every way to reach
it checks the value first, and nothing in the line itself says so. A value with a space, a quote, a `;` or a `$(`
that gets past one check becomes shell code, run as root. `Fail2banManager` had the same shape until #346.

## The rule

The shell's script is text written in the source, never built at run time. Every value goes in as a positional
parameter and the script reads it as `"$1"`, `"$2"`, or all of them as `"$@"`, always quoted:

    UpdateManager.sh("pkg query %v \"$1\"", 20, pkg)

Then a value is one word for the shell whatever it holds: a quote, a `;`, a `$(...)`, a space or a `*` stay in the
value. The checks before stay where they are: they say what a value may be, the parameters say that it can never
be more than a value.

- `Shell.runShellWith(timeout, script, values...)` runs `sh -c script sh values...`: `$0` is `sh`, the values are
  `$1`... A null value is refused by `ProcessBuilder`, never passed as "null".
- `UpdateManager.sh(script, seconds, values...)` and `UpdateManager.ok(script, seconds, values...)` do the same,
  with the output or the success as before.
- A regular expression or a pkg expression is built in Java and passed whole, as one value: `grep -qE "$1" "$2"`.
- A list of files is passed as values and read as `"$@"`; when one value comes first: `p=$1; shift; grep -lE "$p"
  "$@"`.
- A glob after a value stays outside the quotes: `ls -1 "$1"/conf.d/*.conf`.
- A constant counts as text written in the source only if it is one: a `static final String` whose value is
  literals only. A constant computed at run time (a folder found on the system) is a value.

## The check

`ShellValuesTest` reads the sources: in the files of the list `DONE` no script of a shell has anything but
literals and constants made of literals. It finds the calls of `UpdateManager.sh` and `ok`, `PackagePlan.sh`,
`Shell.runShell`, `Shell.runShellWith`, and `"sh", "-c"` or `"/bin/sh", "-c"` followed by the script. Part 1 shows
that it can fail; part 2 runs `runShellWith` with values that would be code in a line (`a; touch`, `$(touch)`,
quotes, a `*`, a space, a new line) and checks that each comes back as it was and that nothing was touched.

It also prints how many lines with a value are left in the other files. When the list holds every file, the check
covers the whole panel: then only the wrappers themselves (`UpdateManager.sh(String cmd, ...)`) take a script that
is not literal, and the test names them.

## The order

One PR per group of files, each with the suite, the pages that show what the files read, and the output of the
reading functions compared on the VM between the jar before and the jar after (the same JSON, or the difference
explained).

The numbers are `ShellValuesTest`'s count on 16/12/2026.

| Group | Files | Scripts with a value | State |
|---|---|---|---|
| 1 | `Shell.runShellWith`, `ShellValuesTest`, `CompatibilityChecks` | 38 | done (#358) |
| 2 | `PythonTransition`, `RoundcubeDiagnostics` | 48 | done |
| 3 | `Mysql84Move`, `RoundcubeUpdate` | 43 | done |
| 4 | `PanelUsage`, `PackageRemoval`, `Dovecot24Move` | 55 | done |
| 5 | `LockRecovery`, `GuidedUpdate`, `JavaUpdate`, `PackageMaintenance` | 54 | done |
| 6 | `ServerReboot`, `SystemChecks`, `FreebsdRelease`, `PanelBootStart`, `PackagePlan` | 46 | done |
| 7 | the other 23 files, with the wrappers (`UpdateManager.sh`, `Shell.runShell`) that stay | 74 | |
