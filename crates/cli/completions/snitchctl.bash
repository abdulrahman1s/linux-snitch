# Completions of snitchctl for bash.
_snitchctl() {
    local word=${COMP_WORDS[COMP_CWORD]} before=${COMP_WORDS[COMP_CWORD - 1]}
    local command=${COMP_WORDS[1]} words
    case $before in
        --for) words="once quit restart hour forever" ;;
        --start) words="1 15 monday saturday sunday" ;;
        --protocol) words="tcp udp icmp" ;;
        import | backup) compopt -o default; return ;;
        *)
            case $COMP_CWORD:$command in
                1:*) words="status connections log watch alerts answer mode pause resume profile rules lists groups limits dns backup restore mcp demo completions --help --version" ;;
                2:mode) words="alert silent-allow silent-deny" ;;
                2:pause) words="5 10 30 60" ;;
                2:rules) words="list check add enable disable delete export import" ;;
                2:lists) words="list add enable disable delete update" ;;
                2:groups) words="list add show enable disable delete update may-allow only-deny" ;;
                2:limits) words="list add enable disable delete allow block" ;;
                2:dns) words="status providers on off set test speed log pause resume flush" ;;
                2:completions) words="bash zsh fish" ;;
                2:profile)
                    local IFS=$'\n'
                    local names
                    names=$(snitchctl status --json 2>/dev/null | jq -r '.profiles[].name' 2>/dev/null)
                    # Names may have spaces.
                    mapfile -t COMPREPLY < <(compgen -W "$names"$'\n'none -- "$word")
                    COMPREPLY=("${COMPREPLY[@]// /\\ }")
                    return
                    ;;
                3:answer) words="allow deny" ;;
                *:answer) words="--host --domain --any --this-port --for" ;;
                3:rules) words="allow deny ask" ;;
                *:rules) words="--app --process --in --out --domain --host --address --local --port --protocol --profile --priority --note" ;;
                *:lists) words="--hosts --hours" ;;
                *:dns)
                    case ${COMP_WORDS[2]} in
                        set | test) words=$(snitchctl dns providers --json 2>/dev/null | jq -r '.[].id' 2>/dev/null) ;;
                        speed) words="https http3 tls quic dnscrypt udp tcp" ;;
                        log) words="on off" ;;
                    esac
                    [[ ${COMP_WORDS[2]} != set ]] || words+=" --local"
                    ;;
                *:groups) words="--may-allow --hours" ;;
                3:limits) words="warn block" ;;
                5:limits) words="day week month" ;;
                *:limits) words="--app --start" ;;
                *:watch) words="--alerts" ;;
                *:mcp) words="--changes" ;;
                *:log) words="--follow --denied --app" ;;
                *:restore)
                    [[ $word == -* ]] || { compopt -o default; return; }
                    words="--replace"
                    ;;
            esac
            words+=" --json --demo"
            ;;
    esac
    mapfile -t COMPREPLY < <(compgen -W "$words" -- "$word")
}
complete -F _snitchctl snitchctl
