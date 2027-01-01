# Completions of snitchctl for fish.
complete -c snitchctl -f
complete -c snitchctl -l json -d "For programs"
complete -c snitchctl -l demo -d "Use invented data"
complete -c snitchctl -n __fish_use_subcommand -l help -d "Show the help"
complete -c snitchctl -n __fish_use_subcommand -l version -d "Show the version"
complete -c snitchctl -n __fish_use_subcommand -a "status connections log watch alerts answer mode pause resume profile rules lists groups limits dns backup restore mcp demo completions"
complete -c snitchctl -n "__fish_seen_subcommand_from mode" -a "alert silent-allow silent-deny"
complete -c snitchctl -n "__fish_seen_subcommand_from pause" -a "5 10 30 60" -d "Minutes"
complete -c snitchctl -n "__fish_seen_subcommand_from profile" -a "none (snitchctl status --json 2>/dev/null | jq -r '.profiles[].name' 2>/dev/null)"
complete -c snitchctl -n "__fish_seen_subcommand_from completions" -a "bash zsh fish"
complete -c snitchctl -n "__fish_seen_subcommand_from backup restore" -F
complete -c snitchctl -n "__fish_seen_subcommand_from restore" -l replace -d "Remove what is there first"
complete -c snitchctl -n "__fish_seen_subcommand_from watch" -l alerts -d "Show alerts here"
complete -c snitchctl -n "__fish_seen_subcommand_from mcp" -l changes -d "Let it change rules, too"
complete -c snitchctl -n "__fish_seen_subcommand_from log" -l follow -d "Go on with new ones"
complete -c snitchctl -n "__fish_seen_subcommand_from log" -l denied -d "Only denied ones"
complete -c snitchctl -n "__fish_seen_subcommand_from log" -l app -x -d "Only of this app"
complete -c snitchctl -n "__fish_seen_subcommand_from answer" -a "allow deny"
complete -c snitchctl -n "__fish_seen_subcommand_from answer" -l host -d "Only this server"
complete -c snitchctl -n "__fish_seen_subcommand_from answer" -l domain -d "The domain"
complete -c snitchctl -n "__fish_seen_subcommand_from answer" -l any -d "Any server"
complete -c snitchctl -n "__fish_seen_subcommand_from answer" -l this-port -d "Only this port"
complete -c snitchctl -n "__fish_seen_subcommand_from answer" -l for -x -a "once quit restart hour forever"
complete -c snitchctl -n "__fish_seen_subcommand_from rules" -a "list check add enable disable delete export"
complete -c snitchctl -n "__fish_seen_subcommand_from rules" -a import -F
complete -c snitchctl -n "__fish_seen_subcommand_from add; and __fish_seen_subcommand_from rules" -a "allow deny ask"
for option in app process domain host address port profile note
    complete -c snitchctl -n "__fish_seen_subcommand_from rules" -l $option -x
end
complete -c snitchctl -n "__fish_seen_subcommand_from rules" -l protocol -x -a "tcp udp icmp"
complete -c snitchctl -n "__fish_seen_subcommand_from rules" -l in
complete -c snitchctl -n "__fish_seen_subcommand_from rules" -l out
complete -c snitchctl -n "__fish_seen_subcommand_from rules" -l local
complete -c snitchctl -n "__fish_seen_subcommand_from rules" -l priority
complete -c snitchctl -n "__fish_seen_subcommand_from lists" -a "list add enable disable delete update"
complete -c snitchctl -n "__fish_seen_subcommand_from lists" -l hosts -d "Without what is below each name"
complete -c snitchctl -n "__fish_seen_subcommand_from lists" -l hours -x
complete -c snitchctl -n "__fish_seen_subcommand_from groups" -a "list add show enable disable delete update may-allow only-deny"
complete -c snitchctl -n "__fish_seen_subcommand_from groups" -l may-allow -d "Also its rules that allow"
complete -c snitchctl -n "__fish_seen_subcommand_from groups" -l hours -x
complete -c snitchctl -n "__fish_seen_subcommand_from limits; and not __fish_seen_subcommand_from add" -a "list add enable disable delete allow block"
complete -c snitchctl -n "__fish_seen_subcommand_from limits; and __fish_seen_subcommand_from add" -a "warn block day week month"
complete -c snitchctl -n "__fish_seen_subcommand_from limits" -l app -x -d "Its ID"
complete -c snitchctl -n "__fish_seen_subcommand_from limits" -l start -x -d "Day of the month or week"
set -l dns "__fish_seen_subcommand_from dns; and not __fish_seen_subcommand_from status providers on off set test speed log pause resume flush"
complete -c snitchctl -n "$dns" -a "status providers on off set test speed log pause resume flush"
complete -c snitchctl -n "__fish_seen_subcommand_from dns; and __fish_seen_subcommand_from set test" -a "(snitchctl dns providers --json 2>/dev/null | jq -r '.[].id' 2>/dev/null)"
complete -c snitchctl -n "__fish_seen_subcommand_from dns; and __fish_seen_subcommand_from set" -l local -x -d "A domain of your network"
complete -c snitchctl -n "__fish_seen_subcommand_from dns; and __fish_seen_subcommand_from speed" -a "https http3 tls quic dnscrypt udp tcp"
complete -c snitchctl -n "__fish_seen_subcommand_from dns; and __fish_seen_subcommand_from log" -a "on off"
