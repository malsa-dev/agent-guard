import assert from 'node:assert/strict';
import { performance } from 'node:perf_hooks';
import { test } from 'node:test';
import { checkCommand, checkRead } from '../src/rules.mjs';

const rule = (cmd, shell = 'bash', config = undefined) => checkCommand(cmd, shell, config)?.rule ?? null;

test('git-worktree blocks destructive commands including bypasses, and allows safe git operations', () => {
  const blocked = [
    'git stash',
    'git stash pop',
    'git reset --hard HEAD~1',
    'git checkout -- src/index.ts',
    'git checkout main',
    'git -C /repo restore .',
    'git restore --worktree src/app.ts',
    'git clean -fd',
    'cd repo && git checkout main',
    'git.exe reset --hard',
    'git -P reset --hard',
    'git "reset" --hard',
    "'git' reset --hard",
    'bash -c "git reset --hard"',
    'bash -xc "git reset --hard"',
    'sh -ec "git checkout ."',
    'eval "git reset --hard"',
    'iex "git reset --hard"',
    'powershell -Command "git stash"',
    'powershell "git reset --hard"',
    '(cd sub && git reset --hard)',
    '{ git reset --hard; }',
    'sleep 1 & git reset --hard',
    'git \\\n  reset --hard',
    'git switch -f main',
    'git switch --discard-changes main',
    'git checkout -f -b tmp',
    '/usr/bin/env git reset --hard',
    'env -u FOO git reset --hard',
    'timeout 10 git reset --hard',
    'echo $((1 << 2))\ngit reset --hard',
    '{ echo $((1 << 2)); git reset --hard; }',
    'cat <<EOF\nhello\nEOF\ngit reset --hard',
    'echo ${#x}; git reset --hard',
    'n=${#files}; git reset --hard',
    'echo "$(echo "it\'s")"; git reset --hard',
    'echo "$(echo "a # b")"; git reset --hard',
    'x="$(date +"%Y # %m")"; git reset --hard',
    'cmd /c "cd repo & git reset --hard"',
    'bash <<\'EOF\'\ngit reset --hard\nEOF',
    'echo $(echo $(echo $(echo $(echo $(git reset --hard)))))',
    'files=($(git reset --hard))',
    'echo $(( $(git reset --hard) + 1 ))',
    '((git reset --hard); echo x)',
    'while git reset --hard; do :; done',
    'case x in *) git reset --hard;; esac',
    'xargs git reset --hard',
    'doas git reset --hard',
    'watch -n 1 git reset --hard',
    'setsid git reset --hard',
    'stdbuf -oL git reset --hard',
    'time -p git reset --hard',
    'echo $\'a\\\'b\'; git reset --hard',
    "echo 'a\\' ; git reset --hard",
    'case x in (foo) git reset --hard;; esac',
    'cat <<EOF\n$(echo "$(echo "it\'s")"; git reset --hard)\nEOF',
    // Comment hash follows parser lexical state, not raw previous character
    'echo $(echo a)#b; git reset --hard',
    'echo $((1+2))#x; git reset --hard',
    'cd My\\ Dir\\ #1 && git reset --hard',
    'echo \\;#x; git reset --hard',
    // Plain brace expansion `{a` and bare `{` inside `${...}` do NOT suppress `#` line comments
    "echo {a # it's\ngit reset --hard",
    "echo {a # don't}\ngit reset --hard",
    "curl http://h/{id # it's\ngit reset --hard",
    "echo ${x:-{} # it's\ngit reset --hard",
    "json=${JSON:-{} # it's default\ngit reset --hard",
    "echo ${x:-${y:-{}} # it's\ngit reset --hard",
    // Closing `)` of standalone subshell/arithmetic starts a new word, while `[[ ... ]]` regex/extglob and `<(...)` stay in-word
    "(echo a)# it's\ngit reset --hard",
    "((x=1))# it's\ngit reset --hard",
    'while read -r l; do [[ $l =~ ^([^#]*)#(.*)$ ]] && l=${BASH_REMATCH[1]}; git reset --hard; done <<< "a # b"',
    '[[ $ref =~ ^(fix|close)#[0-9]+$ ]] || git reset --hard',
    "l='v#1'; [[ $l == @(v|V)#* ]] && git reset --hard",
    '[[ $l =~ (#) ]] && git reset --hard',
    'cat <(echo a)#x 2>/dev/null; git reset --hard',
    "case 'a[' in a[) # it's\ngit reset --hard;; esac",
    // Disproved arithmetic candidates `(( ... ) )` reparse comments as nested subshells
    "((echo a # it's\ngit reset --hard # it's\n) )",
    "echo $((echo a # '\ngit reset --hard #'\n) )",
    "((echo a\necho b # it's\ngit reset --hard # it's\n) )",
    // Heredoc headers with pipelines/chains, here-strings, and `<<` inside `${...}`, array subscripts, or multiline arithmetic
    "bash <<'EOF' 2>&1 | tee log.txt\ngit reset --hard\nEOF",
    "bash <<'EOF' && echo done\ngit reset --hard\nEOF",
    "bash -s <<'EOF'; echo x\ngit reset --hard\nEOF",
    'bash <<< "git reset --hard"',
    'bash<<<"git reset --hard"',
    'cat <<A <<B\nhello\nA\n$(git reset --hard)\nB',
    "cat <<'EOF' | bash\ngit reset --hard\nEOF",
    'echo "git reset --hard" | bash',
    "printf 'git stash\\n' | bash",
    "printf '%s\\n' 'git reset --hard' | bash",
    'echo -e "git reset --hard\\n" | bash',
    "echo $(cat <<'EOF'\n)\nEOF\n); git reset --hard",
    'echo ${a[1<<2]}\ngit reset --hard',
    'a[1<<2]=x\ngit reset --hard',
    'a[1 << 2]=x\ngit reset --hard',
    'echo ${x:1<<2}\ngit reset --hard',
    'echo ${x:-<<EOF}\ngit reset --hard',
    'x=$((\n1 << 2\n))\ngit reset --hard',
    '((\n1 << 2\n))\ngit reset --hard',
    // `$(( ... ) ...)` subshell fallback & `$[...]` legacy arithmetic
    'echo $((git reset --hard); echo x)',
    'echo $((git reset --hard) )',
    'echo $((git reset --hard) && echo x)',
    'echo $[1<<2]\ngit reset --hard',
    'echo $[ $(git reset --hard) + 1 ]',
    // `$(case ... esac)` pattern arms
    'echo $(case x in a) git reset --hard;; esac)',
    'echo $(case x in (a|b) git reset --hard;; esac)',
    'echo $(case x in a) git reset --hard; esac)',
    // Nested POSIX backticks
    'echo `echo \\`git reset --hard\\``',
    'echo `echo \\`echo \\\\\\`git reset --hard\\\\\\`\\``',
    // cmd parentheses/caret/for/if and common execution wrappers
    'cmd /c "(git reset --hard)"',
    'cmd //c "git reset --hard"',
    'cmd //c"git reset --hard"',
    'cmd /c "for %i in (1) do git reset --hard"',
    "cmd /c \"for /f %i in ('git reset --hard') do echo %i\"",
    "cmd /c \"if 1==1 for /f %i in ('git reset --hard') do echo %i\"",
    "cmd /c \"for /f %i in ('echo a ^& git reset --hard') do echo %i\"",
    'cmd /c "for /f \\"usebackq\\" %i in (`git reset --hard`) do echo %i"',
    'cmd /c "git re^set --hard"',
    'cmd /c "if exist a (echo ok) else git reset --hard"',
    'cmd /c "call @git reset --hard"',
    'command -p git reset --hard',
    'ionice -c 3 git reset --hard',
    'wsl bash -c "git reset --hard"',
    'find . -exec git reset --hard \\;',
    // Here-string followed by newline must not swallow following lines as a heredoc
    'cat <<< "hello"\ngit reset --hard',
    // `#` inside `${...}`, arithmetic `((...))`, or after standalone `\r` in Bash is not a comment
    'l=${line%% #*}; git reset --hard',
    'echo ${x:- #}; git reset --hard',
    'echo ${x/ #/b}; git reset --hard',
    '((x=1 #2)); git reset --hard',
    'echo a\r#b; git reset --hard',
    // Compact one-line Bash function definition
    'f(){ git reset --hard; }; f',
    // Heredoc across child-frame newline, for ((;;)) shift, multi-stage pipe, and leading `<<EOF`
    'cat <<EOF; (echo a\nbody\nEOF\necho b)\ngit reset --hard',
    'for ((i=0; i<1<<3;\n i++)); do git reset --hard; done',
    'cat <<EOF | tee /tmp/x | bash\ngit reset --hard\nEOF',
    '<<EOF bash\ngit reset --hard\nEOF',
    // Leading output redirection
    '>/dev/null git reset --hard',
    // Compact `cmd /c`, `start /b`, `coproc`, `env -S`, `su -c`, and `trap`
    'cmd /c"git reset --hard"',
    'cmd /c "start /b git reset --hard"',
    'coproc git reset --hard',
    'env -S "git reset --hard"',
    'su -c "git reset --hard"',
    "trap 'git reset --hard' EXIT",
  ];
  for (const c of blocked) assert.equal(rule(c), 'git-worktree', c);

  // PowerShell `${a #}`, compact/typed/chained/indexed/tuple assignments, standalone CR, closing-brace `#`, and piped `iex`
  assert.equal(rule('echo ${a #}; git reset --hard', 'powershell'), 'git-worktree');
  assert.equal(rule('$out=git reset --hard', 'powershell'), 'git-worktree');
  assert.equal(rule('$r=git push --force 2>&1', 'powershell'), 'git-force-push');
  assert.equal(rule('$x += git reset --hard', 'powershell'), 'git-worktree');
  assert.equal(rule('${x} = git reset --hard', 'powershell'), 'git-worktree');
  assert.equal(rule('[string]$x = git reset --hard', 'powershell'), 'git-worktree');
  assert.equal(rule('$a = $b = git reset --hard', 'powershell'), 'git-worktree');
  assert.equal(rule('$x.Prop = git reset --hard', 'powershell'), 'git-worktree');
  assert.equal(rule("$h['k'] = git stash", 'powershell'), 'git-worktree');
  assert.equal(rule("$h[ 'k' ] = git stash", 'powershell'), 'git-worktree');
  assert.equal(rule('$h.$k = git reset --hard', 'powershell'), 'git-worktree');
  assert.equal(rule('[Console]::Title = git reset --hard', 'powershell'), 'git-worktree');
  assert.equal(rule('$x.y::z = git reset --hard', 'powershell'), 'git-worktree');
  assert.equal(rule('$x=&git reset --hard', 'powershell'), 'git-worktree');
  assert.equal(rule('&git reset --hard', 'powershell'), 'git-worktree');
  assert.equal(rule('&"git" reset --hard', 'powershell'), 'git-worktree');
  assert.equal(rule('$a, $b = git stash', 'powershell'), 'git-worktree');
  assert.equal(rule("if ($x) { Write-Host a }# it's\ngit reset --hard", 'powershell'), 'git-worktree');
  assert.equal(rule('Write-Host hi\rgit reset --hard', 'powershell'), 'git-worktree');
  assert.equal(rule('Write-Host hi # note\rgit reset --hard', 'powershell'), 'git-worktree');
  assert.equal(rule("'git reset --hard' | iex", 'powershell'), 'git-worktree');
  assert.equal(rule("'Write-Host ok' | iex", 'powershell'), null);
  assert.equal(rule('git push --force>/dev/null', 'bash'), 'git-force-push');
  assert.equal(rule("printf 'git push --force\\n' | bash", 'bash'), 'git-force-push');
  assert.equal(rule('echo -e "git push --force\\n" | bash', 'bash'), 'git-force-push');
  assert.equal(rule("printf 'rm -rf ~\\n' | sh", 'bash'), 'destructive-rm');
  assert.equal(rule('echo ok\r\n# git reset --hard', 'bash'), null);
  assert.equal(rule("trap '' INT", 'bash'), null);
  assert.equal(rule('trap - EXIT', 'bash'), null);
  assert.equal(rule('cmd /c "for /f %i in (files.txt) do echo %i"', 'bash'), null);

  // PowerShell escaped space before `#` and cmd caret escape non-false-positive
  assert.equal(rule('echo a` #b; git reset --hard', 'powershell'), 'git-worktree');
  assert.equal(rule('cmd /c "echo a ^& git reset --hard"', 'powershell'), null);
  assert.equal(rule('command -v git', 'bash'), null);

  // Excessive nested shell depth fails closed rather than silently allowing
  let deepEval = 'git reset --hard';
  for (let d = 0; d < 18; d++) {
    deepEval = `eval ${JSON.stringify(deepEval)}`;
  }
  assert.equal(rule(deepEval, 'bash'), 'nested-shell-depth');

  // Deeply nested heredoc+subst (depth 3000, ~60KB) must run iteratively in O(N) without stack overflow
  let deepHdPrefix = '';
  let deepHdSuffix = '';
  for (let d = 0; d < 3000; d++) {
    deepHdPrefix += `cat <<E${d}\n$(`;
    deepHdSuffix = `\nE${d}\n)${deepHdSuffix}`;
  }
  const tDeepHd = performance.now();
  assert.equal(rule(`${deepHdPrefix}git reset --hard${deepHdSuffix}`, 'bash'), 'git-worktree');
  assert.ok(performance.now() - tDeepHd < 3000, 'depth-3000 nested heredoc must run iteratively in O(N)');

  // Nested double-quote / heredoc force-push bypasses & PowerShell here-strings
  assert.equal(rule('n="$(grep -c "useEffect(" src/App.tsx)" && git push --force', 'bash'), 'git-force-push');
  assert.equal(
    rule('git commit -m "$(cat <<\'EOF\'\nFix 5" pipe\nEOF\n)" && git push --force', 'bash'),
    'git-force-push',
  );
  assert.equal(
    rule('$body = @"\n{"title": "Fix issue #12"}\n"@\ngit push --force', 'powershell'),
    'git-force-push',
  );
  assert.equal(
    rule('$body = @"\n{"text": "see (docs"}\nit is 5" tall\n"@\ngit push --force', 'powershell'),
    'git-force-push',
  );

  // PowerShell-specific quoting, block/group syntax, and call-operator bypasses
  assert.equal(rule('Set-Location "C:\\repo\\"; git reset --hard; Write-Host "done"', 'powershell'), 'git-worktree');
  assert.equal(rule('& "C:\\Program Files\\Git\\cmd\\git.exe" reset --hard', 'powershell'), 'git-worktree');
  assert.equal(rule('if (Test-Path x) { git reset --hard }', 'powershell'), 'git-worktree');
  assert.equal(rule('try { git reset --hard } catch {}', 'powershell'), 'git-worktree');
  assert.equal(rule('cmd /c "cd repo & git reset --hard"', 'powershell'), 'git-worktree');

  // Bash metacharacter `)` / `>&-` / `<&-` comment boundaries, compact `{(` blocks, and case extglob parens
  for (const c of [
    "f()# it's\n{ :; }\ngit reset --hard\n# '",
    "if(true)# it's\nthen git reset --hard; fi\n# '",
    "while(false)# it's\ndo :; done\ngit reset --hard\n# '",
    "time(echo a)# it's\ngit reset --hard\n# '",
    "{(echo a)# it's\n}; git reset --hard\n# '",
    "!(echo a)# it's\ngit reset --hard\n# '",
    "exec 3>&-# it's\ngit reset --hard\n# '",
    "exec 4<&-# it's\ngit reset --hard\n# '",
    "((echo a)# it's\n)\ngit reset --hard\n# '",
    "(((echo a))# it's\n)\ngit reset --hard\n# '",
    "shopt -s extglob\ncase a in *(a))# it's\ngit reset --hard;; esac\n# '",
    'a[0]=1 b[1<<2]=2 git reset --hard',
  ]) {
    assert.equal(rule(c, 'bash'), 'git-worktree', c);
  }

  // Double-quoted `${...}` inner quotes, command substitutions, POSIX/dash syntax, extglob `!(...)`, and Bash array recovery
  for (const c of [
    `echo "\${x:-'"'}"; git reset --hard # '`,
    `echo "\${x:-"'"}"; git reset --hard # '`,
    `echo "\${x#'"'}"; git reset --hard # '`,
    `echo "\${x/'"'/}"; git reset --hard # '`,
    `echo "\${x:-\${y:-'"'}}"; git reset --hard # '`,
    `echo "\${x:-'}'}"; git reset --hard # '`,
    `echo "\${x:-'\$(git reset --hard)'}"`,
    `echo "\${x:-\$'\$(git reset --hard)'}"`,
    `echo "\${x:-'\${y:-\$(git reset --hard)}'}"`,
    `echo "\${x:-'\$((\$(git reset --hard)))'}"`,
    `echo "\${x:-'}"; git reset --hard; echo "'}"`,
    `sh -c 'echo "\${x:-'\\''}"; git reset --hard; echo "'\\''}"'`,
    `bash --posix -c 'echo "\${x:-'\\''}"; git reset --hard; echo "'\\''}"'`,
    `POSIXLY_CORRECT=1 bash -c 'echo "\${x:-'\\''}"; git reset --hard; echo "'\\''}"'`,
    `set -o posix\necho "\${x:-'}"; git reset --hard; echo "'}"`,
    `sh -c 'echo $[; git reset --hard'`,
    `dash -c 'echo $[; git reset --hard'`,
    `sh -c '((git reset --hard))'`,
    `dash -c '((git reset --hard))'`,
    `sh -c "echo \\$'\\\\' ; git reset --hard ; echo #'"`,
    `sh -c "[[ a # '\ngit reset --hard\n'"`,
    `sh -c 'echo hi &>/dev/null git reset --hard'`,
    `echo '((git reset --hard))' | sh`,
    `sh <<'EOF'\n((git reset --hard))\nEOF`,
    `shopt -s extglob\n!(echo a)#; git reset --hard`,
    `shopt -s extglob\n!(echo a)#; echo "\${x:-'}"; git reset --hard; echo "'}"`,
    `echo \${x:-((}\ngit reset --hard\n# ))`,
    `echo \${x:-[}\ngit reset --hard\n# ]`,
    `x=(;\ngit reset --hard\n)`,
    `x=(<<EOF\ngit reset --hard\nEOF\n)`,
    `x+=(;\ngit reset --hard\n)`,
    `declare -a x=(;\ngit reset --hard\n)`,
    `local x=(;\ngit reset --hard\n)`,
    `x=(a\n;git reset --hard\n)`,
    `x=(; '\ngit reset --hard\n')`,
    `x=(; "\ngit reset --hard\n")`,
    `x=(|\ngit reset --hard\n)`,
    `x=(&\ngit reset --hard\n)`,
    `x=((\ngit reset --hard\n)`,
    `x=(a >b\ngit reset --hard\n)`,
    `<<'EOF' git reset --hard\nEOF`,
    `<<"EOF" git reset --hard\nEOF`,
    `<<-'EOF' git reset --hard\nEOF`,
    `<<'EOF'\\\n git reset --hard\nEOF`,
    `<<'EOF' bash\ngit reset --hard\nEOF`,
  ]) {
    assert.equal(rule(c, 'bash'), 'git-worktree', c);
  }
  assert.equal(rule('((git reset --hard))', 'dash'), 'git-worktree');
  assert.equal(rule('x=(;\ncat .env\n)', 'bash'), 'secret-print');
  assert.equal(rule(`echo "\${HOME:+'\$(rm -rf ~)'}"`, 'bash'), 'destructive-rm');
  assert.equal(rule(`echo "\${x:-'\$(cat .env)'}"`, 'bash'), 'secret-print');
  assert.equal(rule('echo "${x:=\'`git push --force`\'}"', 'bash'), 'git-force-push');
  assert.equal(rule(`echo "\${x:-'\$(echo ok)'}"`, 'bash'), null);
  assert.equal(rule(`echo "\${x:-'\\\$(git reset --hard)'}"`, 'bash'), null);
  assert.equal(rule('arr=(git status); arr2=( $(cat .env) ); arr3=([1<<2]=a "a;b" "c|d")', 'bash'), null);

  // PowerShell braced variables, `--%` stop-parsing, backtick continuations, `<#` / `#` comments, and Unicode quotes
  for (const c of [
    `echo "\${a"}"; git reset --hard # "`,
    `echo "\${a\`"}}"; git reset --hard # }`,
    `echo \${a"}; git reset --hard # "`,
    `echo 'a\u2019; git reset --hard; \u2018b'`,
    `echo \u201Ca"; git reset --hard; "b\u201D`,
    `echo "hello"# it's\ngit reset --hard\n# '`,
    `echo 'hello'# it's\ngit reset --hard\n# '`,
    `echo \u201Chello\u201D# it's\ngit reset --hard\n# '`,
    `echo @'\nhi\n'@# it's\ngit reset --hard\n# '`,
    `$null = 1# it's\ngit reset --hard`,
    `echo $a[0]# it's\ngit reset --hard`,
    `echo $a[ 0 ]# it's\ngit reset --hard`,
    `echo $a.b# it's\ngit reset --hard`,
    `echo (1)[0]# it's\ngit reset --hard`,
    `echo 'x'[0]# it's\ngit reset --hard`,
    `$null = $env:x# it's\ngit reset --hard`,
    `$null = [int]::MaxValue# it's\ngit reset --hard`,
    `echo -Path:# it's\ngit reset --hard`,
    `echo foo#; git reset --hard`,
    `$x = echo foo#; git reset --hard`,
    `where.exe --% '\ngit reset --hard\n#'`,
    `echo --% "\ngit reset --hard\n#"`,
    `where.exe --% <#\ngit reset --hard\n#>`,
    `where.exe --% \`\ngit reset --hard`,
    `where.exe --% '\rgit reset --hard\r#'`,
    `where.exe --%\t'\ngit reset --hard\n#'`,
    `& where.exe --% '\ngit reset --hard\n#'`,
    `echo --% ' | git reset --hard`,
    `echo --% "" | git reset --hard`,
    `echo --% \u201C" | git reset --hard`,
    `echo --% \u201D" | git reset --hard`,
    `echo --% \u201E" | git reset --hard`,
    `$a = 5; $a --% 2; git reset --hard`,
    `$a = @(5); $a[0] --% 2; git reset --hard`,
    `\${a} = 5; \${a} --% 2; git reset --hard`,
    `$script:a = 5; $script:a --% 2; git reset --hard`,
    `$a.Count --% 2; git reset --hard`,
    `[int]$a --% 2; git reset --hard`,
    `-$a --% 2; git reset --hard`,
    `!$a --% 2; git reset --hard`,
    `$x = $a --% 2; git reset --hard`,
    `& { $a --% 2; git reset --hard }`,
    `if ($a --% 2) { git reset --hard }`,
    `while ($a --% 2) { git reset --hard }`,
    `echo 1, --% a; git reset --hard`,
    `.5 + $a --% 2; git reset --hard`,
    `,$a --% 2; git reset --hard`,
    `echo --%\u00A0'\ngit reset --hard\n#'`,
    `echo\u00A0--% "\ngit reset --hard`,
    `echo --%\u0085'\ngit reset --hard\n#'`,
    `echo --%\u3000'\ngit reset --hard\n#'`,
    `echo --%\v'\ngit reset --hard\n#'`,
    `echo --%\f'\ngit reset --hard\n#'`,
    `echo --%; '\ngit reset --hard\n#'`,
    `echo --%, '\ngit reset --hard\n#'`,
    `echo @'\u00A0\nit's\n'@\ngit reset --hard\n#'`,
    `echo @"\u3000\nit"s\n"@\ngit reset --hard\n#"`,
    `echo a@'\nx'\ngit reset --hard\n'@'`,
    `echo a@"\nx"\ngit reset --hard\n"@"`,
    `git --% reset --hard`,
    `cmd --% /c git reset --hard`,
    `cmd --% /c "git reset --hard"`,
    `bash --% -c "git reset --hard"`,
    `echo a \` \ngit reset --hard`,
    `echo a \`\t\ngit reset --hard`,
    `echo a \`  \r\ngit reset --hard`,
    `\` git reset --hard`,
    `\`  git reset --hard`,
    `\`\tgit reset --hard`,
    `\`\u00A0git reset --hard`,
    `git \` reset --hard`,
    `git \`  reset \`  --hard`,
    `return git reset --hard`,
    `return [int]$x = git reset --hard`,
    `throw git reset --hard`,
    `exit git reset --hard`,
    `echo a<#\ngit reset --hard\n#>`,
    `echo $a<#\ngit reset --hard\n#>`,
    `$x = echo a<#\ngit reset --hard\n#>`,
    `echo a,b<#\ngit reset --hard\n#>`,
    // Attached backtick + CR/LF (escaped CR or parameter end leaves LF as statement terminator)
    `echo a\`\r\ngit reset --hard`,
    `Get-ChildItem -Recurse\`\r\ngit reset --hard`,
    `Get-ChildItem -Recurse\`\ngit reset --hard`,
    `echo a\`\n#; git reset --hard`,
    `echo -a.\`\n#; git reset --hard`,
    `$a = 1\`\r\ngit reset --hard`,
    // Bidirectional here-string boundaries (operator/member vs literal command-mode tokens)
    `$a.@'\nit's\n'@; git reset --hard`,
    `$x-F@'\nit's\n'@; git reset --hard`,
    `%@'\n'; git reset --hard <#\n'@ #>`,
    `echo a]@'\n'; git reset --hard <#\n'@ #>`,
    `~@'\n'; git reset --hard <#\n'@ #>`,
    `-=@'\n'; git reset --hard <#\n'@ #>`,
    `1.@'\n'; git reset --hard <#\n'@ #>`,
    `echo -a::@'\n'; git reset --hard <#\n'@ #>`,
    // Stop-parsing context boundaries (`-a:`, `>`, `<`, `{`, `}`, backtick+space, backtick-escaped `--%`)
    `echo -a: --% x; git reset --hard`,
    `echo a > --% x; git reset --hard`,
    `echo \` --% ' | git reset --hard`,
    `echo --%{ '\ngit reset --hard\n#'`,
    `echo --%} '\ngit reset --hard\n#'`,
    `echo \`--% ' | git reset --hard`,
    `echo -\`-% ' | git reset --hard`,
    `echo --\`% ' | git reset --hard`,
    `& $env:ComSpec /c "git reset --hard"`,
    `& \${env:ComSpec} /c "git reset --hard"`,
    // Mid-word quotes & subexpressions do not terminate the PowerShell argument token
    `echo a"b"#; git reset --hard`,
    `echo a"b"\`\r\ngit reset --hard`,
    `echo a$(1)#; git reset --hard`,
    `echo a$(1)\`\r\ngit reset --hard`,
    `echo a\u201cb\u201d#; git reset --hard`,
    `echo a"b".#; git reset --hard`,
    // Flow-control keywords (`return`/`throw`/`exit`/`elseif`/`until`/`break`/`continue`) & parameter backticks
    `return =#; git reset --hard`,
    `throw =#; git reset --hard`,
    `exit =#; git reset --hard`,
    `elseif =#; git reset --hard`,
    `until =#; git reset --hard`,
    `if (1) { return =#; git reset --hard }`,
    `return a#x\`\n#; git reset --hard`,
    `break foo\`\ngit reset --hard`,
    `continue foo\`\r\ngit reset --hard`,
    `break &\`\ngit reset --hard`,
    `echo -a\`'#'\ngit reset --hard`,
    `echo -a\`; git reset --hard`,
    `echo -a\`:@'\na'b\n'@; git reset --hard`,
    `echo -a\` #'\ngit reset --hard`,
    `$v==#; git reset --hard`,
    `echo ""a.#; git reset --hard`,
    // Multi-site pairwise composition (opposite interpretations on the same axis in one command)
    `echo x@"\n";+@'\na'b\n'@; git reset --hard\n"@"`,
    `echo x@"\r\n";+@'\r\na'b\r\n'@; git reset --hard\r\n"@"`,
    `echo x@"\n";-@'\na'b\n'@; git reset --hard\n"@"`,
    `echo x@"\n";!@'\na'b\n'@; git reset --hard\n"@"`,
    `$x = $y.z#'\n$#; git reset --hard`,
    `$x = $y.z#'\n$x\\#; git reset --hard`,
    `$x = $y.z#'\n$y.z:#; git reset --hard`,
    `$x = $y.z#'\necho a"b"#; git reset --hard`,
    `cmd --% /c start "x" /b /wait git reset --hard`,
    `cmd /c git^ reset --hard`,
    // Number-prefixed generic tokens, compound statement prefixes & call operator, special/grouped LHS, label fallback, redirection targets, and escape decoding
    `1"a"#; git reset --hard`,
    `$x = 1"a"#; git reset --hard`,
    `exit 0'a'#; git reset --hard`,
    `1$(1)#; git reset --hard`,
    `return&git reset --hard`,
    `throw&git reset --hard`,
    `exit&git reset --hard`,
    `break&git reset --hard`,
    `continue&git reset --hard`,
    `param()&git reset --hard`,
    `param() git reset --hard`,
    `param(). git reset --hard`,
    `param().#; git reset --hard`,
    `data{}&git reset --hard`,
    `data{} git reset --hard`,
    `data{}. git reset --hard`,
    `data{}.#; git reset --hard`,
    `data{}a"b"#; git reset --hard`,
    `if(1){} git reset --hard`,
    `if(1){}. git reset --hard`,
    `if(1){}.#; git reset --hard`,
    `try{}catch{}.#; git reset --hard`,
    `do{}while(0).#; git reset --hard`,
    `:lbl while($false){} git reset --hard`,
    `$x =&git reset --hard`,
    `$x +=&git reset --hard`,
    `$x =git reset --hard`,
    `$$ = git reset --hard`,
    `$^ -= git reset --hard`,
    `$? = git reset --hard`,
    `($x) = git reset --hard`,
    `($x)=git reset --hard`,
    `[int].5=&git reset --hard`,
    `[int].5=\`\ngit reset --hard`,
    `$x[ 0 ].a=git reset --hard`,
    `:x';git reset --hard`,
    `:x";git reset --hard`,
    `:x\u2018;git reset --hard`,
    `:x\u201C;git reset --hard`,
    `:x\`;git reset --hard`,
    `2>$null-#;git reset --hard`,
    `2>$null<#;git reset --hard`,
    `1 >$null-#;git reset --hard`,
    `2>\${x}-#;git reset --hard`,
    `iex "echo a\`ngit reset --hard"`,
    `iex -Command "echo a\`ngit reset --hard"`,
    `iex -c:"echo a\`ngit reset --hard"`,
    `bash -c "g\`rit reset --hard"`,
    `powershell -c "echo a\`ngit reset --hard"`,
    `"echo a\`ngit reset --hard" | iex`,
    `iex @"\necho a\ngit reset --hard\n"@`,
    `iex @'\necho a\ngit reset --hard\n'@`,
    `@"\necho a\`ngit reset --hard\n"@ | iex`,
    `@'\ngit reset --hard\n'@ | bash`,
    `cmd /c "git reset" --hard`,
    `cmd --% /c "git reset" --hard`,
    `cmd /c start "x""y" /b /wait git reset --hard`,
    `cmd /c start """" /b /wait git reset --hard`,
  ]) {
    assert.equal(rule(c, 'powershell'), 'git-worktree', c);
  }
  assert.equal(rule("echo a'b'#; Get-Content .env", 'powershell'), 'secret-print');
  assert.equal(rule('echo a"b"#; git push --force', 'powershell'), 'git-force-push');
  assert.equal(rule('1"a"#; Remove-Item -Recurse -Force ~', 'powershell'), 'destructive-rm');
  assert.equal(rule('return&Remove-Item -Recurse -Force ~', 'powershell'), 'destructive-rm');
  // POSIX/dash backslash + CRLF, Git Bash CR stripping, ANSI-C escapes, leading/mid redirections, and `$$` PID boundary
  assert.equal(rule('echo a\\\r\ngit reset --hard', 'bash'), 'git-worktree');
  assert.equal(rule('echo a\\\r\ngit reset --hard', 'dash'), 'git-worktree');
  assert.equal(rule('echo a\\\r\ngit reset --hard', 'sh'), 'git-worktree');
  assert.equal(rule('g\\\r\nit reset --hard', 'bash'), 'git-worktree');
  assert.equal(rule('echo a\\\r\n#; git reset --hard', 'bash'), 'git-worktree');
  assert.equal(rule('g\rit reset --hard', 'bash'), 'git-worktree');
  assert.equal(rule('g\rit reset --hard', 'sh'), 'git-worktree');
  assert.equal(rule('echo a;\\\rgit reset --hard', 'bash'), 'git-worktree');
  assert.equal(rule('cat <<EOF\nEOF\r\r\ngit reset --hard', 'bash'), 'git-worktree');
  assert.equal(rule('git push --for\rce', 'bash'), 'git-force-push');
  assert.equal(rule('c\rat .env', 'bash'), 'secret-print');
  assert.equal(rule('r\rm -rf /', 'bash'), 'destructive-rm');
  assert.equal(rule('cmd //c "git^ reset --hard"', 'bash'), 'git-worktree');
  assert.equal(rule("bash -c $'echo a\\ngit reset --hard'", 'bash'), 'git-worktree');
  assert.equal(rule("eval $'g\\rit reset --hard'", 'bash'), 'git-worktree');
  assert.equal(rule('eval -- "git reset --hard"', 'bash'), 'git-worktree');
  assert.equal(rule("$'g\\x69t' reset --hard", 'bash'), 'git-worktree');
  assert.equal(rule("$'g\\151t' reset --hard", 'bash'), 'git-worktree');
  assert.equal(rule("$'g\\u0069t' reset --hard", 'bash'), 'git-worktree');
  assert.equal(rule("$'git\\x00safe' reset --hard", 'bash'), 'git-worktree');
  assert.equal(rule("cat $'.e\\x6ev'", 'bash'), 'secret-print');
  assert.equal(rule('<<<x git reset --hard', 'bash'), 'git-worktree');
  assert.equal(rule('<<<x git push --force', 'bash'), 'git-force-push');
  assert.equal(rule('echo a; <.env git reset --hard', 'bash'), 'git-worktree');
  assert.equal(rule('<>/dev/null git reset --hard', 'bash'), 'git-worktree');
  assert.equal(rule('>|/dev/null git reset --hard', 'bash'), 'git-worktree');
  assert.equal(rule('{fd}>/dev/null git reset --hard', 'bash'), 'git-worktree');
  assert.equal(rule("echo $$'\\' ; git reset --hard", 'bash'), 'git-worktree');
  assert.equal(rule("echo $$$$'\\' ; git reset --hard", 'bash'), 'git-worktree');
  assert.equal(rule("echo $$'\\' ; rm -rf ~", 'bash'), 'destructive-rm');
  assert.equal(rule('git log \\\r\n  --oneline', 'bash'), null);
  for (const safePs of [
    'icacls . --% /grant Users:F',
    'echo --% " | git reset --hard',
    "echo --% '; git reset --hard",
    'echo a `\ngit reset --hard',
    'echo a `\r\ngit reset --hard',
    'echo a <#\ngit reset --hard\n#>',
    '$x = 1<# harmless note #>',
    'echo 1,<#\ngit reset --hard\n#>',
    "echo @'\u00A0\ngit reset --hard\n'@",
    "echo ('a'+@'\ngit reset --hard\n'@)",
    "[string]@'\ngit reset --hard\n'@",
    "echo -InputObject:@'\ngit reset --hard\n'@",
    '$a = 5; $a --% 2; git status',
    'return "git reset --hard"',
    'throw "do not run git reset --hard"',
    'exit 0',
    '& $env:ComSpec /c "echo hello"',
  ]) {
    assert.equal(rule(safePs, 'powershell'), null, safePs);
  }

  // Combined cmd switches, head separators (`/`, `,`, `;`, `=`, `"cmd"/c`, `^`), and compact `for /f` syntax
  for (const [c, sh, expected] of [
    ['cmd //s/c "git reset --hard"', 'bash', 'git-worktree'],
    ['cmd //s/c "rd /s /q C:\\\\"', 'bash', 'destructive-rm'],
    ['cmd /s/c "git reset --hard"', 'powershell', 'git-worktree'],
    ['cmd /d/c "git reset --hard"', 'powershell', 'git-worktree'],
    ['cmd /q/c "git reset --hard"', 'powershell', 'git-worktree'],
    ['cmd /e:on/c"git reset --hard"', 'powershell', 'git-worktree'],
    ['cmd /r git reset --hard', 'powershell', 'git-worktree'],
    ['cmd.exe /R git reset --hard', 'powershell', 'git-worktree'],
    ['cmd /s/r "git reset --hard"', 'powershell', 'git-worktree'],
    ['cmd //r "git reset --hard"', 'bash', 'git-worktree'],
    ['MSYS_NO_PATHCONV=1 cmd /r "git reset --hard"', 'bash', 'git-worktree'],
    ['cmd /c "cmd/c git reset --hard"', 'powershell', 'git-worktree'],
    ['cmd /c "cmd,/c git reset --hard"', 'powershell', 'git-worktree'],
    ['cmd /c "cmd;/c git reset --hard"', 'powershell', 'git-worktree'],
    ['cmd /c "cmd=/c git reset --hard"', 'powershell', 'git-worktree'],
    ['cmd /c "cmd.exe/c git reset --hard"', 'powershell', 'git-worktree'],
    ['cmd /c "cmd/r git reset --hard"', 'powershell', 'git-worktree'],
    ['cmd /c "C:\\Windows\\System32\\cmd.exe,/c git reset --hard"', 'powershell', 'git-worktree'],
    [`cmd /c '"cmd"/c git reset --hard'`, 'powershell', 'git-worktree'],
    [`cmd /c 'cmd" "/c git reset --hard'`, 'powershell', 'git-worktree'],
    ['cmd //c "\\"cmd\\"/c git reset --hard"', 'bash', 'git-worktree'],
    ['cmd //c "cmd\\" \\"/c git reset --hard"', 'bash', 'git-worktree'],
    ['cmd /c "cmd^/c git reset --hard"', 'powershell', 'git-worktree'],
    ['cmd /c "c^md/c git reset --hard"', 'powershell', 'git-worktree'],
    ['cmd //c "cmd/c git reset --hard"', 'bash', 'git-worktree'],
    ['cmd //c "cmd;/c git reset --hard"', 'bash', 'git-worktree'],
    [`cmd /c "for /f %a in ('cmd/c git reset --hard') do echo %a"`, 'powershell', 'git-worktree'],
    ['cmd /c "powershell -Command echo ok; git reset --hard"', 'powershell', 'git-worktree'],
    ['call,cmd/c git reset --hard', 'cmd', 'git-worktree'],
    ['if,1==1,git reset --hard', 'cmd', 'git-worktree'],
    ['start/b,git reset --hard', 'cmd', 'git-worktree'],
    ['rd/s/q C:\\', 'cmd', 'destructive-rm'],
    ['for %a in (1)do git reset --hard', 'cmd', 'git-worktree'],
    ["for /f %i in ('echo x')do git reset --hard", 'cmd', 'git-worktree'],
    ["for /f %i in ('git reset --hard')do @echo %i", 'cmd', 'git-worktree'],
    ["for /f %i in (^'git reset --hard^') do @echo %i", 'cmd', 'git-worktree'],
    [`for /f "tokens=*" %i in ('"git reset --hard"') do @echo %i`, 'cmd', 'git-worktree'],
    [`for /f "tokens=*" %i in ('""git" reset --hard"') do @echo %i`, 'cmd', 'git-worktree'],
    ['for /f "usebackq" %i in (^`git reset --hard^`) do @echo %i', 'cmd', 'git-worktree'],
    [`for /f "delims=usebackq" %a in ('git reset --hard') do echo %a`, 'cmd', 'git-worktree'],
    [`for /f "tokens=1 delims=usebackq" %a in ('git reset --hard') do echo %a`, 'cmd', 'git-worktree'],
    ['for /f "usebackqtokens=*" %a in (`git reset --hard`) do echo %a', 'cmd', 'git-worktree'],
    ['for /f,"usebackq" %a in (`git reset --hard`) do echo %a', 'cmd', 'git-worktree'],
    [`cmd /c 'for /f "delims=usebackq" %a in (''git reset --hard'') do echo %a'`, 'powershell', 'git-worktree'],
    ['for,%a,in,(1),do,git reset --hard', 'cmd', 'git-worktree'],
    ['if 1==2 (echo ok)else git reset --hard', 'cmd', 'git-worktree'],
    ['if 1==2 (echo ok) else,git reset --hard', 'cmd', 'git-worktree'],
    ['@ git reset --hard', 'cmd', 'git-worktree'],
    ['@\tgit reset --hard', 'cmd', 'git-worktree'],
    [',git reset --hard', 'cmd', 'git-worktree'],
    [';git reset --hard', 'cmd', 'git-worktree'],
    ['=git reset --hard', 'cmd', 'git-worktree'],
    ['(;git reset --hard)', 'cmd', 'git-worktree'],
    ['if 1==1 (,git reset --hard)', 'cmd', 'git-worktree'],
    ['call==git reset --hard', 'cmd', 'git-worktree'],
    ['"" ,git reset --hard', 'cmd', 'git-worktree'],
    ['" ",git reset --hard', 'cmd', 'git-worktree'],
    ['" "git reset --hard', 'cmd', 'git-worktree'],
    ['cmd /c,git reset --hard', 'cmd', 'git-worktree'],
    ['cmd /c =git reset --hard', 'cmd', 'git-worktree'],
    ['cmd ,/c git reset --hard', 'cmd', 'git-worktree'],
    ['cmd\t;/c git reset --hard', 'cmd', 'git-worktree'],
    ['cmd(/c git reset --hard', 'cmd', 'git-worktree'],
    ['cmd.exe(/c git reset --hard', 'cmd', 'git-worktree'],
    ['cmd (/c git reset --hard', 'cmd', 'git-worktree'],
    ['cmd" /c git reset --hard', 'cmd', 'git-worktree'],
    ['cmd" /c "git reset --hard', 'cmd', 'git-worktree'],
    ['cmd="/c git reset --hard', 'cmd', 'git-worktree'],
    ['cmd.exe" "/c" ",git reset --hard', 'cmd', 'git-worktree'],
    ['cmd "/c" git reset --hard', 'cmd', 'git-worktree'],
    ['cmd /c "echo a & git reset --hard', 'cmd', 'git-worktree'],
    ['cmd /c ^"git reset --hard^"', 'cmd', 'git-worktree'],
    ['%COMSPEC% /c git reset --hard', 'cmd', 'git-worktree'],
    ['"%COMSPEC%"/c git reset --hard', 'cmd', 'git-worktree'],
    ["@@for /f %i in ('git reset --hard') do @echo %i", 'cmd', 'git-worktree'],
    ["cmd /c '@ type .env'", 'powershell', 'secret-print'],
    ["cmd /c ',type .env'", 'powershell', 'secret-print'],
    ['type=.env', 'cmd', 'secret-print'],
    ['type ,.env', 'cmd', 'secret-print'],
    ["cmd /c '@ rd /s /q C:\\'", 'powershell', 'destructive-rm'],
    ["cmd /c ',rd /s /q C:\\'", 'powershell', 'destructive-rm'],
    ["cmd /c 'cmd ,/c rd /s /q C:\\'", 'powershell', 'destructive-rm'],
    ["cmd /c 'cmd(/c rd /s /q C:\\'", 'powershell', 'destructive-rm'],
    ['rd(/s /q C:\\', 'cmd', 'destructive-rm'],
    ['rd ,/s /q C:\\', 'cmd', 'destructive-rm'],
    // Mid-word / quoted cmd `/c`, Unicode cmd whitespace (U+0085/U+00A0/U+180E), and DOS internal command splits
    ['cmd x/c git reset --hard', 'cmd', 'git-worktree'],
    ['cmd "x/c git reset --hard"', 'cmd', 'git-worktree'],
    ['cmd @/c git reset --hard', 'cmd', 'git-worktree'],
    ['cmd x/c type .env', 'powershell', 'secret-print'],
    ['cmd="x/c type .env"', 'cmd', 'secret-print'],
    ['\u0085git reset --hard', 'cmd', 'git-worktree'],
    ['\u00A0git reset --hard', 'cmd', 'git-worktree'],
    ['\u180Egit reset --hard', 'cmd', 'git-worktree'],
    ['type.env', 'cmd', 'secret-print'],
    ['type\u0085.env', 'cmd', 'secret-print'],
    ['type^.env', 'cmd', 'secret-print'],
    ['type.\\.env', 'cmd', 'secret-print'],
    ['type\\.env', 'cmd', 'secret-print'],
    ['rd. /s /q', 'cmd', 'destructive-rm'],
    ['rd\\. /s /q', 'cmd', 'destructive-rm'],
    ['del.\\* /s /q', 'cmd', 'destructive-rm'],
    // Caret + whitespace delimiters, `start "title"` skipping, and `for /f` secret file reading
    ['git^ reset --hard', 'cmd', 'git-worktree'],
    ['git reset^ --hard', 'cmd', 'git-worktree'],
    ['git^ push --force', 'cmd', 'git-force-push'],
    ['type^ .env', 'cmd', 'secret-print'],
    ['rd^ /s^ /q^ .', 'cmd', 'destructive-rm'],
    ['start "x" /b git reset --hard', 'cmd', 'git-worktree'],
    ['start "my title" /b /wait git reset --hard', 'cmd', 'git-worktree'],
    ['start /b "x" git reset --hard', 'cmd', 'git-worktree'],
    ['start /d "C:\\tmp" "x" /b git reset --hard', 'cmd', 'git-worktree'],
    ['start,"x",/b,git reset --hard', 'cmd', 'git-worktree'],
    ['for /f "delims=" %a in (.env) do @echo %a', 'cmd', 'secret-print'],
    ['for /f "usebackq delims=" %a in (".env") do @echo %a', 'cmd', 'secret-print'],
    ['for /f "delims=" %a in (.env) do set x=%a', 'cmd', 'secret-print'],
    ['for /f "delims=" %a in (.env) do @set x=%a & echo %a', 'cmd', 'secret-print'],
    ['for /f "delims=" %a in (.env,x) do @echo %a', 'cmd', 'secret-print'],
    [`cmd /c 'for /f "delims=" %a in (.env) do set x=%a'`, 'powershell', 'secret-print'],
    ['cmd /c "git reset" --hard', 'cmd', 'git-worktree'],
    ['cmd /s /c "git reset" --hard', 'cmd', 'git-worktree'],
    ['cmd /d /q /c "git reset" --hard', 'cmd', 'git-worktree'],
    ['cmd /r "git reset" --hard', 'cmd', 'git-worktree'],
    ['cmd /c "rd /s" /q .', 'cmd', 'destructive-rm'],
    ['start "x""y" /b /wait git reset --hard', 'cmd', 'git-worktree'],
    ['start """" /b /wait git reset --hard', 'cmd', 'git-worktree'],
    ['<nul git reset --hard', 'cmd', 'git-worktree'],
    ['if "=="=="==" git reset --hard', 'cmd', 'git-worktree'],
    ['if ""=="" git reset --hard', 'cmd', 'git-worktree'],
    ['if a == a git reset --hard', 'cmd', 'git-worktree'],
    ['if,"=="=="==",git reset --hard', 'cmd', 'git-worktree'],
  ]) {
    assert.equal(rule(c, sh), expected, c);
  }
  assert.equal(rule('type.txt', 'cmd'), null);
  assert.equal(rule('cmd /r echo hello', 'powershell'), null);
  assert.equal(rule('%COMSPEC% /c echo hello', 'cmd'), null);
  assert.equal(rule(`for /f "tokens=*" %i in ('"echo hello"') do @echo %i`, 'cmd'), null);
  assert.equal(rule('for /f "delims=" %a in (".env") do @echo %a', 'cmd'), null);
  assert.equal(rule('for /f "delims=" %a in (.env) do @set SECRET=%a', 'cmd'), null);
  assert.equal(rule('start "My App" /b notepad.exe', 'cmd'), null);

  // PowerShell Unicode dashes (en dash, em dash, horizontal bar) on destructive flags & encoding
  assert.equal(rule('Remove-Item \u2013Recurse \u2013Force ~', 'powershell'), 'destructive-rm');
  assert.equal(rule('Remove-Item \u2014Recurse \u2014Force C:\\', 'powershell'), 'destructive-rm');
  assert.equal(rule('Remove-Item \u2015Recurse \u2015Force /', 'powershell'), 'destructive-rm');
  assert.equal(rule('Remove-Item \u2013Recurse \u2013Force ./dist', 'powershell'), null);

  const allowed = [
    'git status',
    'git stash list',
    'git stash show -p',
    'git diff',
    'git switch main',
    'git switch -c fix/bug',
    'git checkout -b feat/new-branch',
    'git restore --staged src/index.ts',
    'git push origin main',
    'git add src/push/handler.ts -f',
    'git rm -r --cached .',
    'git commit -m "undo the git reset from earlier"',
    'git commit -m "docs: never run rm -rf / on prod"',
    'git commit -m "fix (git reset issue)"',
    'git log --oneline -n 5',
    'git worktree add ../wt-feature',
    'echo "don\'t" \'$(git reset --hard)\'',
    'cat > NOTES.md <<EOF\ngit checkout main\nEOF',
    'git commit -m "$(cat <<\'EOF\'\ndon\'t use git stash\ngit stash pop\nEOF\n)"',
  ];
  for (const c of allowed) assert.equal(rule(c), null, c);

  // PowerShell trailing backslash in double quotes must not falsely trigger on commit message
  assert.equal(rule('Set-Location "C:\\repo\\"; git commit -m "undo git reset"', 'powershell'), null);
});

test('git-force-push blocks all force-push variants in linear time and respects allowForceWithLease', () => {
  for (const c of [
    'git push --force',
    'git push -f origin main',
    'git push -uf origin main',
    'git push -fu origin main',
    'git push origin +main',
    'git push origin "+main"',
    'git push --force-with-lease',
  ]) {
    assert.equal(rule(c), 'git-force-push', c);
  }

  assert.equal(rule('git push --force-with-lease', 'bash', { allowForceWithLease: true }), null);
  assert.equal(rule('git push --force-with-lease --force-if-includes', 'bash', { allowForceWithLease: true }), null);
  assert.equal(rule('git push --force', 'bash', { allowForceWithLease: true }), 'git-force-push');
  assert.equal(rule('git push origin feat/clean', 'bash'), null);

  // Regression tests against O(N^2) / ReDoS on long inputs, repeated substitutions, and unclosed brackets
  const longCmd = 'git push '.repeat(2000);
  const t0 = performance.now();
  assert.equal(rule(longCmd), null);
  assert.ok(performance.now() - t0 < 1500, 'git-force-push must run in linear time');

  const manySubs = '$(a) '.repeat(20000);
  const t1 = performance.now();
  assert.equal(rule(manySubs), null);
  assert.ok(performance.now() - t1 < 3000, 'repeated substitutions must run in linear O(N) time');

  const unclosedParens = '('.repeat(40000);
  const t2 = performance.now();
  assert.equal(rule(unclosedParens, 'powershell'), null);
  assert.ok(performance.now() - t2 < 3000, 'unclosed brackets must run in linear O(N) time');

  const manyHeredocs = 'cat<<A\nA\n'.repeat(20000);
  const t3 = performance.now();
  assert.equal(rule(manyHeredocs, 'bash'), null);
  assert.ok(performance.now() - t3 < 3000, 'repeated heredocs must run in linear O(N) time');

  // Disproved nested `$((` reparse must stay O(N) (no 2^n explosion) and fail closed when budget is exceeded
  const arithBomb = '$((echo a #\n'.repeat(32) + ') )\n'.repeat(32) + 'git reset --hard';
  const t4 = performance.now();
  assert.equal(rule(arithBomb, 'bash'), 'git-worktree');
  assert.ok(performance.now() - t4 < 3000, 'nested disproved $(( must run in O(N)');

  const arithQuoteBomb = "$((echo a # '\n".repeat(32) + ') )\n'.repeat(32) + 'git reset --hard';
  const t5 = performance.now();
  assert.ok(rule(arithQuoteBomb, 'bash'), 'quoted nested disproved $(( must fail closed');
  assert.ok(performance.now() - t5 < 3000, 'quoted nested disproved $(( must run in O(N)');

  const deepBudgetBomb = "((echo a # '\n".repeat(10) + ') )\n'.repeat(10) + 'echo safe';
  const t6 = performance.now();
  assert.equal(rule(deepBudgetBomb, 'bash'), 'nested-shell-depth');
  assert.ok(performance.now() - t6 < 3000, 'reparse budget exhaustion must fail closed in O(N)');

  // cmd `for` / `for /f`, PowerShell `#` ambiguity scans, and `printf` must stay linear O(N) on pathological inputs
  const t7 = performance.now();
  assert.equal(rule('for /f '.repeat(20000), 'cmd'), null);
  assert.equal(rule(`${'for,%i,in,(1),do,'.repeat(10000)}echo ok`, 'cmd'), null);
  assert.ok(performance.now() - t7 < 4000, 'repeated cmd for /f tokens must run in O(N)');

  const t8 = performance.now();
  assert.equal(rule(`printf '%s%${'0'.repeat(20000)}d' ${"'' ".repeat(1000)}| bash`, 'bash'), null);
  assert.ok(performance.now() - t8 < 3000, 'printf with long format and many empty args must run in O(N)');

  const t9 = performance.now();
  assert.equal(rule(`echo ${'a#'.repeat(20000)} 'x'\necho ok`, 'powershell'), null);
  assert.ok(performance.now() - t9 < 3000, 'repeated PowerShell mid-word # tokens must run in O(N)');

  // Benign repeated bash -c with `${A:-'x'}` must NOT falsely hit budget, while deep/massive bombs fail closed in O(N)
  const repeatedBenign = Array.from({ length: 12 }, (_, k) => `bash -c 'echo "\${A${k}:-'\\''x'\\''}"'`).join('; ');
  assert.equal(rule(repeatedBenign, 'bash'), null);

  let nestedAltBomb = `echo "\${x:-'ok'}"`;
  for (let k = 0; k < 18; k++) {
    nestedAltBomb = `echo "\${x:-'ok'}"; sh -c ${JSON.stringify(nestedAltBomb)}`;
  }
  const t10 = performance.now();
  assert.equal(rule(nestedAltBomb, 'bash'), 'nested-shell-depth');
  assert.ok(performance.now() - t10 < 3000, 'nested ambiguous parses must respect budget and fail closed in O(N)');

  const t11 = performance.now();
  assert.equal(rule(`${'call,'.repeat(20000)}git reset --hard`, 'cmd'), 'git-worktree');
  assert.equal(rule(`${'if,1==1,'.repeat(30000)}echo ok`, 'cmd'), null);
  assert.equal(rule(`${'x=(;\n'.repeat(10000)}echo ok`, 'bash'), null);
  assert.ok(performance.now() - t11 < 4000, 'chained cmd call/if and Bash array recovery must run in O(N)');
});

test('destructive-rm blocks catastrophic POSIX & PowerShell recursive deletes while allowing build cleanup', () => {
  const blocked = [
    'rm -rf /',
    '/bin/rm -rf /',
    'rm -rf /*',
    'rm -rf /c/',
    'rm -rf /home',
    'rm -rf /home/alice',
    'rm -rf /Users',
    'rm -rf /c/Users/alice',
    'rm -rf ~',
    'rm -rf $HOME',
    'rm -rf ${HOME:?}',
    'rm -rf ~>/dev/null',
    '2>/dev/null rm -rf /',
    'rm -rf $PWD',
    'rm -rf "$(pwd)"',
    'rm -rf .',
    'rm -rf ..',
    'rm -rf *',
    'rm -rf ./*',
    'rm -r /',
    'rm -rf dist && rm -rf /',
    'rm -Recurse -Force C:\\',
    'Remove-Item -Recurse -Force C:\\',
    'Remove-Item (Get-Location) -Recurse',
    'Remove-Item -Recurse -Force C:\\Users',
    'Remove-Item C:\\Users\\alice -Recurse -Force',
    'Remove-Item -Recurse:$true -Force .',
    'Remove-Item -Path:. -Recurse -Force',
    'Remove-Item `\n -Recurse -Force `\n C:\\',
    'Remove-Item . -r -fo',
    'ri ~ -rec',
    'del -Recurse -Force .',
    'cmd /c "del /s /q C:\\*"',
    'cmd //c "rd /s /q C:\\"',
    'cmd /c "del /s /q *.*"',
    'cmd /c "echo a & del /s /q C:\\*"',
    'cmd /c "if exist build rd /s /q ."',
    'Remove-Item -Recurse -Force $env:USERPROFILE',
    'Get-ChildItem . | Remove-Item -Recurse -Force',
    'Get-ChildItem -Recurse | Remove-Item -Force',
    'Get-ChildItem -Exclude .git | Remove-Item -Recurse -Force',
    'Get-ChildItem | Where-Object { $true } | Remove-Item -Recurse -Force',
    'Get-ChildItem | ForEach-Object { Remove-Item $_ -Recurse -Force }',
    'Get-ChildItem | ForEach-Object { Write-Host ${_}; Remove-Item $_ -Recurse -Force }',
    'echo __AG_GRP_0__; Get-ChildItem | ForEach-Object { Remove-Item $_ -Recurse -Force }',
  ];
  for (const c of blocked) assert.equal(rule(c, 'powershell'), 'destructive-rm', c);
  assert.equal(rule('echo ${#x} && rm -rf /', 'bash'), 'destructive-rm');
  assert.equal(rule('grep -q foo <<< "$out"\nrm -rf /', 'bash'), 'destructive-rm');
  assert.equal(rule('IFS=, read -ra parts <<< "$csv"\necho ok\nrm -rf ~', 'bash'), 'destructive-rm');
  assert.equal(rule('cleanup(){ rm -rf "$HOME"; }; trap cleanup EXIT', 'bash'), 'destructive-rm');
  assert.equal(rule('find . -delete', 'bash'), 'destructive-rm');
  assert.equal(rule('find . -exec rm -rf {} +', 'bash'), 'destructive-rm');

  const allowed = [
    'rm -rf dist',
    'rm -rf ./node_modules',
    'rm -rf /home/user/project/dist',
    'rm -rf build/cache tmp/out',
    'rm file.txt',
    'find . -name "*.tmp" -delete',
    'find ./dist -delete',
    'Remove-Item -Recurse -Force ./dist',
    'Remove-Item -Recurse:$false -Force .',
    'Remove-Item ./temp.log',
    'Remove-Item * -ErrorAction SilentlyContinue',
    'Remove-Item * -Force',
    'Get-ChildItem -Recurse -Include bin,obj | Remove-Item -Recurse -Force',
    "Get-ChildItem -Recurse | Where-Object { $_.Extension -eq '.log' } | Remove-Item -Force",
    'Get-ChildItem ./dist | ForEach-Object { Remove-Item $_ -Recurse -Force }',
    'Get-ChildItem ./dist | Where-Object { $true } | Remove-Item -Recurse -Force',
    'git rm -r --cached .',
    'git commit -m "docs: never run rm -rf / on prod"',
  ];
  for (const c of allowed) assert.equal(rule(c, 'powershell'), null, c);
});

test('secret-print and secret-read protect credentials without blocking templates, public certs, or variable capture', () => {
  // Blocked shell dumps (including leading whitespace, sudo, control flow, backticks, grep, Write-Host)
  for (const [c, sh] of [
    ['cat .env', 'bash'],
    [' cat .env', 'bash'],
    ['cat -n .env', 'bash'],
    ['cat -A .env', 'bash'],
    ['cat -b ~/.aws/credentials', 'bash'],
    ['cat -e .env', 'bash'],
    ['cat -s .env', 'bash'],
    ['cat -t .env', 'bash'],
    ['tail -f .env', 'bash'],
    ['sort -n .env', 'bash'],
    ['uniq -c .env', 'bash'],
    ['base64 -d .env', 'bash'],
    ['od -c .env', 'bash'],
    ['od -w .env', 'bash'],
    ['strings -w .env', 'bash'],
    ['more -p .env', 'bash'],
    ["sed --expression='p' .env", 'bash'],
    ['sed -ep .env', 'bash'],
    ['sed -nep .env', 'bash'],
    ['cmd //c "type .env"', 'bash'],
    ['less -N .env', 'bash'],
    ['grep --color KEY .env', 'bash'],
    ['grep -T KEY .env', 'bash'],
    ['cat .env-production', 'bash'],
    ['sudo cat .env', 'bash'],
    ['if true; then cat .env; fi', 'bash'],
    ['cat .env.local', 'bash'],
    ['cat prod.env', 'bash'],
    ['cat .envrc', 'bash'],
    ['cat ~/.ssh/id_ed25519', 'bash'],
    ['cat ~/.ssh/id_ed25519_github', 'bash'],
    ['cat ~/.aws/credentials', 'bash'],
    ['cat ~/.netrc', 'bash'],
    ['cat ~/.npmrc', 'bash'],
    ['cat ~/.git-credentials', 'bash'],
    ['cat README.md; cat .env', 'bash'],
    ['cat .env fixtures/test.pem', 'bash'],
    ['grep KEY .env', 'bash'],
    ['rg --iglob ".env*" "KEY"', 'bash'],
    ['cat .env*', 'bash'],
    ['cat <.env', 'bash'],
    ['cat<.env', 'bash'],
    ['echo "$(<.env)"', 'bash'],
    ['echo $(< .env)', 'bash'],
    ['echo `<.env`', 'bash'],
    ['echo "$(case "$1" in a) cat .env;; esac)"', 'bash'],
    ['base64 .env', 'bash'],
    ['xxd .env', 'bash'],
    ['cut -d= -f2 .env', 'bash'],
    ['sort .env', 'bash'],
    ['cat <<EOF\n$(cat .env)\nEOF', 'bash'],
    ['echo ${#x} && cat .env', 'bash'],
    ['sed -n 1,5p .env', 'bash'],
    ['echo "it\'s $(cat .env)"', 'bash'],
    ['echo $(cat .env)', 'bash'],
    ['echo `cat .env`', 'bash'],
    ['Get-Content ./keystore.properties', 'powershell'],
    ['Get-Content -Path:.env', 'powershell'],
    ['head -n 5 server.pem', 'bash'],
    ['Write-Host $(Get-Content .env)', 'powershell'],
    ['Write-Host (Get-Content .env)', 'powershell'],
    ['(Get-Content .env) | Select-String KEY', 'powershell'],
  ]) {
    assert.equal(rule(c, sh, { allowReadPatterns: ['fixtures[/\\\\]test\\.pem$'] }), 'secret-print', c);
  }

  // Allowed: search pattern literals, templates, public certs/keys, allowlisted fixture, cp, variable capture
  for (const [c, sh] of [
    ['grep -rn "process.env" src/', 'bash'],
    ['rg "process\\.env" src', 'bash'],
    ['rg "import.meta.env" -g "*.ts"', 'bash'],
    ['rg --iglob "*.ts" "process.env"', 'bash'],
    ['rg --sort path "process.env" src/', 'bash'],
    ['grep -rn "id_rsa" docs/', 'bash'],
    ['Select-String -Pattern "process.env" -Path src\\*.js', 'powershell'],
    ['cat .env.example', 'bash'],
    ['cat .env.local.example', 'bash'],
    ['cat .env.sample', 'bash'],
    ['cat .env.template', 'bash'],
    ['cat .env.example && cp .env.example .env', 'bash'],
    ['cat ~/.ssh/id_ed25519.pub', 'bash'],
    ['cat /etc/ssl/ca-bundle.pem', 'bash'],
    ['cat fixtures/test.pem | head -3', 'bash'],
    ['cat README.md', 'bash'],
    ['$k = Get-Content .env; curl -H "Authorization: $k" https://example.com', 'powershell'],
    ['$k = (Get-Content .env); echo "loaded"', 'powershell'],
    ['TOKEN=$(cat ~/.aws/credentials); echo "loaded"', 'bash'],
    ['TOKEN=$(<.env); echo "loaded"', 'bash'],
    ["export $(grep -v '^#' .env | xargs)", 'bash'],
    ['cat .env.example > .env', 'bash'],
    ['cat .env-example', 'bash'],
  ]) {
    assert.equal(rule(c, sh, { allowReadPatterns: ['fixtures[/\\\\]test\\.pem$'] }), null, c);
  }

  // Blocked file-read paths
  for (const p of [
    '.env',
    '/project/.env.production',
    '/project/.env-production',
    '/project/prod.env',
    '/project/.envrc',
    'C:\\repo\\keystore.properties',
    'C:\\Users\\dev\\.codex\\auth.json',
    '/home/dev/.ssh/id_rsa',
    '/home/dev/.ssh/id_ed25519_work',
    '/home/dev/.netrc',
    '/home/dev/.npmrc',
    '~/.git-credentials',
    '.env.{local,prod}',
    '/app/certs/tls.key',
    '/app/certs/bundle.pem',
  ]) {
    assert.equal(checkRead(p)?.rule, 'secret-read', p);
  }

  // Allowed file-read paths
  for (const p of [
    '.env.example',
    '.env.local.example',
    '.env.sample',
    'example.env',
    '/home/dev/.ssh/id_ed25519.pub',
    '/etc/ssl/certs/ca-bundle.pem',
    '/project/src/keyboard.ts',
    '/project/README.md',
  ]) {
    assert.equal(checkRead(p), null, p);
  }

  assert.equal(checkRead('/app/fixtures/test.pem', { allowReadPatterns: ['fixtures[/\\\\]test\\.pem$'] }), null);
});

test('PowerShell 5.1 encoding and redirect guards apply per segment only to PowerShell', () => {
  assert.equal(rule('Set-Content notes.md $text', 'powershell'), 'ps-encoding');
  assert.equal(rule('Set-Content a.txt x -Encoding utf8; Set-Content b.txt y', 'powershell'), 'ps-encoding');
  assert.equal(rule('sc notes.md $text', 'powershell'), 'ps-encoding');
  assert.equal(rule('ac notes.md $text', 'powershell'), 'ps-encoding');
  assert.equal(rule('sc.exe query Audiosrv', 'powershell'), null);
  assert.equal(rule('C:\\Windows\\System32\\sc.exe query Audiosrv', 'powershell'), null);
  assert.equal(rule('cmd /c "sc query Spooler"', 'powershell'), null);
  assert.equal(rule('Get-Help Set-Content', 'powershell'), null);
  assert.equal(rule('Set-Content a.txt $x -Encoding "utf8"', 'powershell'), null);
  assert.equal(rule('Set-Content a.txt hi `\n -Encoding utf8', 'powershell'), null);
  assert.equal(rule('npm run gc | Out-File out.txt -Encoding utf8', 'powershell'), null);
  assert.equal(rule('$t | Out-File a.txt -Encoding utf8', 'powershell'), null);
  assert.equal(rule('(Get-Content a.md) -replace "a","b" | Set-Content a.md -Encoding utf8', 'powershell'), 'ps-encoding');
  assert.equal(rule('(Get-Content a.md -Encoding utf8) -replace "a","b" | Set-Content a.md -Encoding utf8', 'powershell'), null);

  assert.equal(rule('echo 한글 > memo.txt', 'powershell'), 'ps-redirect');
  assert.equal(rule('echo テスト >> out.txt', 'powershell'), 'ps-redirect');
  assert.equal(rule('@"\n안녕하세요\n"@ > README.md', 'powershell'), 'ps-redirect');
  assert.equal(rule("@'\n안녕하세요\n'@ > f", 'powershell'), 'ps-redirect');
  assert.equal(rule('("안녕") > a.txt', 'powershell'), 'ps-redirect');
  assert.equal(rule('& { "안녕" } > a.txt', 'powershell'), 'ps-redirect');
  assert.equal(rule('@"\nhello ASCII\n"@ > README.md', 'powershell'), null);
  assert.equal(rule("@'\nhello ASCII\n'@ > f", 'powershell'), null);
  assert.equal(rule('("hello") > a.txt', 'powershell'), null);
  assert.equal(rule('<# 한글 주석 #> echo hello > build.log', 'powershell'), null);
  assert.equal(rule('echo hello > build.log 2>&1', 'powershell'), null);
  assert.equal(rule('ping x 2>$null', 'powershell'), null);
  assert.equal(rule('Set-Content out.txt "hi" \u2013Encoding utf8', 'powershell'), null);
  assert.equal(rule('Set-Content out.txt foo#bar -Encoding utf8', 'powershell'), null);
  assert.equal(rule("Set-Content out.txt foo#bar -Value 'hi' -Encoding utf8\necho ok", 'powershell'), null);
  assert.equal(rule('Set-Content out.txt $a[0]# -Encoding utf8', 'powershell'), 'ps-encoding');
  assert.equal(rule('echo \u201Chello\u201D > out.txt', 'powershell'), null);
  assert.equal(rule('echo "a\u2013b" > out.txt', 'powershell'), 'ps-redirect');
  assert.equal(rule('echo \u2013 > out.txt', 'powershell'), 'ps-redirect');
  assert.equal(rule('echo 한글 > memo.txt', 'bash'), null);
  assert.equal(rule('Set-Content notes.md x', 'bash'), null);
});

test('protectedProcesses, disabledRules, and per-segment ignoreInSearch custom rules work via config', () => {
  const cfg = {
    protectedProcesses: ['obs64', 'discord'],
    disabledRules: ['git-force-push'],
    extraSecretPatterns: ['vault\\.txt$'],
    customCommandRules: [
      {
        id: 'no-gradle-stop',
        pattern: '\\bgradlew?(?:\\.bat)?\\b[^\\n|;&]*\\s--stop\\b',
        reason: 'Do not stop the shared Gradle daemon.',
      },
      {
        id: 'no-terraform-destroy',
        pattern: '\\bterraform\\s+destroy\\b',
        ignoreInSearch: true,
        reason: 'Run destroy manually.',
      },
    ],
    customReadRules: [
      {
        id: 'no-private-notes',
        pattern: 'private-diary\\.md$',
        reason: 'Private file.',
      },
    ],
  };

  // Protected process matches quoted names and piped Get-Process, without cross-segment false positives
  assert.equal(rule('Stop-Process -Name obs64 -Force', 'powershell', cfg), 'protected-process');
  assert.equal(rule('Stop-Process -Name "obs64" -Force', 'powershell', cfg), 'protected-process');
  assert.equal(rule('taskkill /IM "discord.exe" /F', 'powershell', cfg), 'protected-process');
  assert.equal(rule('pkill -f "discord"', 'bash', cfg), 'protected-process');
  assert.equal(rule('Get-Process Discord | Stop-Process', 'powershell', cfg), 'protected-process');
  assert.equal(
    rule('Get-Process | Where-Object { $_.Name -eq "discord" } | Stop-Process', 'powershell', cfg),
    'protected-process',
  );
  assert.equal(rule('Stop-Process -Id (Get-Process discord).Id', 'powershell', cfg), 'protected-process');
  assert.equal(rule('kill -9 $(pgrep discord)', 'bash', cfg), 'protected-process');
  assert.equal(rule('pgrep discord | xargs kill', 'bash', cfg), 'protected-process');
  assert.equal(rule("ps aux | grep discord | awk '{print $2}' | xargs kill -9", 'bash', cfg), 'protected-process');
  assert.equal(rule("kill $(ps aux | grep discord | awk '{print $2}')", 'bash', cfg), 'protected-process');
  assert.equal(rule('Get-Process | Where-Object { $_.Name -eq "notepad" } | Stop-Process', 'powershell', cfg), null);
  assert.equal(rule('cd ~/discord-bot && pkill -f node', 'bash', cfg), null);
  assert.equal(rule('taskkill /IM node.exe /F', 'powershell', cfg), null);

  // Deeply nested `kill $(kill $(...))` with protectedProcesses must run in strict O(N)
  const deepKill = 'kill $('.repeat(3000) + 'pgrep x' + ')'.repeat(3000);
  const tDeepKill = performance.now();
  assert.equal(rule(deepKill, 'bash', cfg), null);
  assert.ok(performance.now() - tDeepKill < 3000, 'nested kill $(...) with protectedProcesses must run in O(N)');

  // Disabled rule & custom rules (ignoreInSearch checked per segment!)
  assert.equal(rule('git push --force', 'bash', cfg), null);
  assert.equal(rule('./gradlew --stop', 'bash', cfg), 'no-gradle-stop');
  assert.equal(rule('terraform destroy -auto-approve', 'bash', cfg), 'no-terraform-destroy');
  assert.equal(rule('echo starting && terraform destroy -auto-approve', 'bash', cfg), 'no-terraform-destroy');
  assert.equal(rule('ls; terraform destroy', 'bash', cfg), 'no-terraform-destroy');
  assert.equal(rule('rg -n "terraform destroy" docs/', 'bash', cfg), null);
  assert.equal(checkRead('/safe/vault.txt', cfg)?.rule, 'secret-read');
  assert.equal(checkRead('/notes/private-diary.md', cfg)?.rule, 'no-private-notes');
});

test('blocks diff/sdiff/fc/git diff --no-index secret leaks, set /p and /a, merge redirects, CR in cmd, locale quotes, quoted heredocs, and parenthesized command strings', () => {
  // Secret diff/compare leaks
  assert.equal(rule('diff .env .env.example', 'bash'), 'secret-print');
  assert.equal(rule('diff -u .env.example .env', 'bash'), 'secret-print');
  assert.equal(rule('sdiff .env .env.example', 'bash'), 'secret-print');
  assert.equal(rule('fc .env .env.example', 'cmd'), 'secret-print');
  assert.equal(rule('fc /n .env .env.example', 'powershell'), 'secret-print');
  assert.equal(rule('git diff --no-index .env.example .env', 'bash'), 'secret-print');
  assert.equal(rule('git diff --no-index -- .env.example .env', 'powershell'), 'secret-print');
  // Safe diff/compare controls
  assert.equal(rule('diff README.md CHANGELOG.md', 'bash'), null);
  assert.equal(rule('diff .env.example .env.sample', 'bash'), null);
  assert.equal(rule('fc a.txt b.txt', 'cmd'), null);
  assert.equal(rule('git diff', 'bash'), null);
  assert.equal(rule('git diff --no-index a.txt b.txt', 'bash'), null);

  // cmd `for /f` set /p and set /a print values to stdout
  assert.equal(rule('for /f %a in (.env) do @set /p x=%a', 'cmd'), 'secret-print');
  assert.equal(rule('for /f %a in (.env) do @set /a x=%a', 'cmd'), 'secret-print');
  assert.equal(rule('for /f %a in (.env) do @set x=%a & set /p y=%a', 'cmd'), 'secret-print');
  assert.equal(rule('for /f %a in (.env) do @set x=%a', 'cmd'), null);

  // PowerShell merge redirection followed by -# / -<#
  assert.equal(rule('2>&1-#;git reset --hard', 'powershell'), 'git-worktree');
  assert.equal(rule('npm test 2>&1 -#;git reset --hard', 'powershell'), 'git-worktree');
  assert.equal(rule('3>&1-#;git reset --hard', 'powershell'), 'git-worktree');
  assert.equal(rule('*>&1-#;git reset --hard', 'powershell'), 'git-worktree');

  // PowerShell parenthesized string arguments & piped string expressions
  assert.equal(rule('iex ("git reset --hard")', 'powershell'), 'git-worktree');
  assert.equal(rule('("git reset --hard") | iex', 'powershell'), 'git-worktree');
  assert.equal(rule('cmd /c ("git reset --hard")', 'powershell'), 'git-worktree');
  assert.equal(rule('bash -c ("git reset --hard")', 'powershell'), 'git-worktree');

  // cmd CR stripping (direct, via PowerShell backtick `r, and via Bash $'\r')
  assert.equal(rule('g\rit reset --hard', 'cmd'), 'git-worktree');
  assert.equal(rule('echo a&\r@git reset --hard', 'cmd'), 'git-worktree');
  assert.equal(rule('cmd /c "g`rit reset --hard"', 'powershell'), 'git-worktree');
  assert.equal(rule("cmd //c $'g\\rit reset --hard'", 'bash'), 'git-worktree');

  // Bash locale double quotes $"..."
  assert.equal(rule('eval $"git reset --hard"', 'bash'), 'git-worktree');
  assert.equal(rule('bash -c $"git reset --hard"', 'bash'), 'git-worktree');

  // Quoted heredoc delimiters before subcommand arguments
  assert.equal(rule("git <<'E' reset --hard\nx\nE", 'bash'), 'git-worktree');
  assert.equal(rule('git <<"E" reset --hard\nx\nE', 'bash'), 'git-worktree');
  assert.equal(rule("git <<-'E' reset --hard\nx\nE", 'bash'), 'git-worktree');
  assert.equal(rule("git <<'' reset --hard\n\n", 'bash'), 'git-worktree');
  assert.equal(rule("git <<'E' reset --hard\nx\nE", 'dash'), 'git-worktree');
});
