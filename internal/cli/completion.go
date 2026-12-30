/*
	Copyright 2026 Suman Mandal (GitHub: jijo-OO7)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0
*/

package cli

import (
	"fmt"
	"io"
)

// WriteCompletion outputs shell completion scripts for bash, zsh, or fish.
func WriteCompletion(w io.Writer, shell string) error {
	switch shell {
	case "bash":
		_, err := io.WriteString(w, bashCompletion)
		return err
	case "zsh":
		_, err := io.WriteString(w, zshCompletion)
		return err
	case "fish":
		_, err := io.WriteString(w, fishCompletion)
		return err
	default:
		return fmt.Errorf("unsupported shell %q (allowed: bash, zsh, fish)", shell)
	}
}

const bashCompletion = `_chainrisk() {
  local cur="${COMP_WORDS[COMP_CWORD]}"
  local cmds="inspect sbom-info blast chokepoints diff metrics fleet policy completion version"
  local flags="--format --output --scope --input-format --include-contains --policy --vuln-report --epss --kev --target --show-paths --score --depth-decay --top --max-depth --timeout --max-diagram-nodes --fail-on-impact --fail-on-new-high-impact --fail-on-vuln-impact --fail-on-cycles --fail-on-dangling --fail-on-copyleft --fail-on-expired --min-purl-coverage --root-dir --no-follow --max-file-size --max-nodes --max-edges --quiet --no-color --help"
  if [[ ${COMP_CWORD} -eq 1 ]]; then
    COMPREPLY=( $(compgen -W "${cmds}" -- "${cur}") )
    return 0
  fi
  if [[ ${COMP_WORDS[1]} == "policy" && ${COMP_CWORD} -eq 2 ]]; then
    COMPREPLY=( $(compgen -W "check explain" -- "${cur}") )
    return 0
  fi
  if [[ ${COMP_WORDS[1]} == "completion" && ${COMP_CWORD} -eq 2 ]]; then
    COMPREPLY=( $(compgen -W "bash zsh fish" -- "${cur}") )
    return 0
  fi
  if [[ ${cur} == -* ]]; then
    COMPREPLY=( $(compgen -W "${flags}" -- "${cur}") )
    return 0
  fi
  COMPREPLY=( $(compgen -f -- "${cur}") )
}
complete -F _chainrisk chainrisk
`

const zshCompletion = `#compdef chainrisk
_chainrisk() {
  local -a cmds
  cmds=(
    'inspect:Inspect SBOM packages and dependency graph'
    'sbom-info:Alias for inspect'
    'blast:Analyze downstream blast radius'
    'chokepoints:Rank highest-impact packages'
    'diff:Compare downstream impact between two SBOMs'
    'metrics:Display developer metrics, charts, and insights'
    'fleet:Analyze shared dependencies across multiple SBOMs'
    'policy:Validate or explain a .chainrisk.json policy file'
    'completion:Generate shell completion scripts'
    'version:Print version, commit, and build date'
  )
  if (( CURRENT == 2 )); then
    _describe 'command' cmds
    return
  fi
  if [[ "${words[2]}" == "policy" && CURRENT == 3 ]]; then
    _values 'subcommand' check explain
    return
  fi
  if [[ "${words[2]}" == "completion" && CURRENT == 3 ]]; then
    _values 'shell' bash zsh fish
    return
  fi
  _files
}
compdef _chainrisk chainrisk
`

const fishCompletion = `complete -c chainrisk -f -n '__fish_use_subcommand' -a 'inspect sbom-info blast chokepoints diff metrics fleet policy completion version'
complete -c chainrisk -f -n '__fish_seen_subcommand_from policy' -a 'check explain'
complete -c chainrisk -f -n '__fish_seen_subcommand_from completion' -a 'bash zsh fish'
complete -c chainrisk -l format -a 'text json sarif mermaid markdown dot'
complete -c chainrisk -l scope -a 'runtime dev build all'
complete -c chainrisk -l input-format -a 'auto spdx spdx3 cyclonedx'
complete -c chainrisk -l include-contains
complete -c chainrisk -l score
complete -c chainrisk -l depth-decay -r
complete -c chainrisk -l epss -r
complete -c chainrisk -l kev -r
complete -c chainrisk -l fail-on-copyleft
complete -c chainrisk -l fail-on-expired
complete -c chainrisk -l policy -r
complete -c chainrisk -l vuln-report -r
complete -c chainrisk -l output -r
complete -c chainrisk -l target -r
complete -c chainrisk -l show-paths
complete -c chainrisk -l quiet
complete -c chainrisk -l no-color
`
