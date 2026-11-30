package cli

import (
	"context"
	"fmt"
	"strings"
)

func completionWords() (cmds, flags string) {
	var c, f []string
	for _, cmd := range commands {
		c = append(c, cmd.name)
	}
	for _, fl := range flagSpecs {
		f = append(f, "--"+fl.long)
		if fl.short != "" {
			f = append(f, "-"+fl.short)
		}
	}
	return strings.Join(c, " "), strings.Join(f, " ")
}

const bashCompletion = `# entractl bash completion
_entractl() {
  local cur prev
  cur="${COMP_WORDS[COMP_CWORD]}"
  prev="${COMP_WORDS[COMP_CWORD-1]}"
  case "$prev" in
    -o|--output) COMPREPLY=($(compgen -W "table json tsv csv" -- "$cur")); return ;;
    completion) COMPREPLY=($(compgen -W "bash zsh" -- "$cur")); return ;;
    config) COMPREPLY=($(compgen -W "list get set unset path" -- "$cur")); return ;;
    get|set|unset) if [[ "${COMP_WORDS[1]}" == config ]]; then COMPREPLY=($(compgen -W "tenant client_id cloud output top auth_mode" -- "$cur")); return; fi ;;
    owners) COMPREPLY=($(compgen -W "group app sp device" -- "$cur")); return ;;
  esac
  if [[ "$cur" == -* ]]; then
    COMPREPLY=($(compgen -W "%[2]s" -- "$cur"))
  elif [[ $COMP_CWORD -eq 1 ]]; then
    COMPREPLY=($(compgen -W "%[1]s" -- "$cur"))
  fi
}
complete -F _entractl entractl
`

const zshCompletion = `#compdef entractl
# entractl zsh completion
_entractl() {
  local -a cmds flags
  cmds=(%[1]s)
  flags=(%[2]s)
  if [[ "$words[CURRENT]" == -* ]]; then
    compadd -- $flags
  elif (( CURRENT == 2 )); then
    compadd -- $cmds
  else
    case "$words[CURRENT-1]" in
      -o|--output) compadd table json tsv csv ;;
      completion) compadd bash zsh ;;
      config) compadd list get set unset path ;;
      owners) compadd group app sp device ;;
    esac
  fi
}
compdef _entractl entractl
`

func completionCmd(_ context.Context, a *App) error {
	if len(a.Opts.Args) != 1 {
		return usagef("expected bash or zsh")
	}
	cmds, flags := completionWords()
	switch a.Opts.Args[0] {
	case "bash":
		fmt.Fprintf(a.Stdout, bashCompletion, cmds, flags)
	case "zsh":
		fmt.Fprintf(a.Stdout, zshCompletion, cmds, flags)
	default:
		return usagef("unsupported shell %q (bash, zsh)", a.Opts.Args[0])
	}
	return nil
}
