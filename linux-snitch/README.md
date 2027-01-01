# Linux Snitch for Noctalia

The traffic of the computer in the bar, and a panel with the connections that wait for an
answer, a chart of the last five minutes, the busiest apps, recent denials, the mode and the
profile. Click in the chart to see only a part of it.

<img src="../docs/widget.webp" width="320" alt="The panel">

Needs Noctalia 5.7 or newer, and `snitchctl` of linux-snitch.

```console
$ noctalia msg plugins source add linux-snitch git https://github.com/abdulrahman1s/linux-snitch
$ noctalia msg plugins enable abdulrahman1s/linux-snitch
```

Then add the widget `abdulrahman1s/linux-snitch:traffic` to the bar. A click opens the
panel, a right click the window, and a middle click its settings:

| | |
| --- | --- |
| Style | A meter, dots, bars or a graph of the last minutes, coloured labels, only text, or compact |
| Colours | Pink and blue as in the window, those of your desktop, the colour of the text, three more pairs, or your own |
| Speed | Sent, received, both or none |
| Icon | Yours, or none. It still appears when something waits for you |

In the configuration file:

```toml
[widget.snitch]
type = "abdulrahman1s/linux-snitch:traffic"
style = "graph"       # meter, dots, bars, graph, pills, plain, compact
colors = "own"        # classic, accent, mono, ocean, sunset, forest, own
color_up = "tertiary" # or "#e573f7"
color_down = "primary"
show = "both"         # both, down, up, none
icon = false
```

`compact` looks like the widgets of Noctalia for memory and processor: a symbol and a short number in the colour of
the text. It only changes its symbol while something waits for you. For a small bar, such as beside the notch of a laptop:

```toml
[widget.snitch]
type = "abdulrahman1s/linux-snitch:traffic"
style = "compact"
show = "down"
```

To try it with invented data, run `snitchctl demo` and set *Command* in the settings of the
plugin to a script with `LINUX_SNITCH_SOCKET=$XDG_RUNTIME_DIR/linux-snitch-demo.sock exec
snitchctl "$@"`.
