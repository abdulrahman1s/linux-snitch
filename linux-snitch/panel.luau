--!nonstrict
-- What waits for an answer, the last five minutes, and what was denied. The parts are where
-- Little Snitch has them, in the colors of Noctalia.

local MODES = { "alert", "silent-allow", "silent-deny" }
local MODE_GLYPHS = { alert = "shield-question", ["silent-allow"] = "check", ["silent-deny"] = "shield-x" }
local MODE_COLORS = { alert = "#1a8cff", ["silent-allow"] = "#6cc04a", ["silent-deny"] = "#ff3b30" }

-- Those of the window, too.
local UP, DOWN = "#e573f7", "#1a8cff"
local PAUSED = "#e08a00"
local PAUSES = { 5, 10, 30, 60 } -- minutes
local WHITE, RED, ORANGE, GREEN = "#ffffff", "#ff3b30", "#ff4b0a", "#4cae2f"
local CARD, TRACK = "surface_container", "on_surface/0.1"
local HALF = 62 -- height of the chart, above and below its middle
local METER = 108
local APPS = 5
local DENIALS = 8

-- The first icon takes long, as Noctalia then looks for all. Not while the panel opens.
noctalia.appIconPath("application-x-executable", 24)

local open = false
local failure = nil
-- Alerts that were answered here, until the service says that they are over.
local answered = {}
-- Which part shows more: "mode", "profile", "lists", "denied" or nil.
local more = nil
-- Bars that were chosen, by their number since 1970: they move.
local chosen = nil

local render

local function run(arguments)
  local command = { noctalia.getConfig("command") or "snitchctl" }
  table.move(arguments, 1, #arguments, 2, command)
  failure = nil
  noctalia.runAsync(command, function(result)
    if result.exitCode ~= 0 then
      failure = noctalia.string.trim(result.stderr)
      answered = {}
      render()
    end
  end)
end

local function window(page)
  return function()
    local command = { noctalia.getConfig("window") or "linux-snitch" }
    if page then
      table.insert(command, "--page")
      table.insert(command, page)
    end
    noctalia.runAsync(command)
    panel.close()
  end
end

local function toggle(part)
  return function()
    more = more ~= part and part or nil
    render()
  end
end

local function text(props)
  props.maxLines = props.maxLines or 1
  return ui.label(props)
end

local function small(value, key)
  return text({ key = key, text = value, fontSize = 11, color = "on_surface_variant" })
end

local function size(bytes)
  local unit, units = 1, { "b", "kb", "mb", "gb", "tb" }
  while bytes >= 999.5 and unit < #units do
    bytes /= 1000
    unit += 1
  end
  local digits = (unit == 1 or bytes >= 99.95) and 0 or 1
  return noctalia.tr("unit." .. units[unit], { amount = string.format("%." .. digits .. "f", bytes) })
end

local function number(value)
  local digits = string.format("%d", value)
  local result = string.gsub(string.reverse(digits), "(%d%d%d)", "%1,")
  return (string.gsub(string.reverse(result), "^,", ""))
end

local function icon(name, pixels)
  pixels = pixels or 24
  local path = name
  if name and string.sub(name, 1, 1) ~= "/" then
    path = noctalia.appIconPath(name, pixels)
  end
  if path then
    return ui.image({ path = path, width = pixels, height = pixels, fit = "contain" })
  end
  return ui.glyph({ name = "app-window", size = pixels - 2, width = pixels, color = "on_surface_variant" })
end

-- A symbol on a square with round corners.
local function tile(glyph, fill, color, pixels)
  pixels = pixels or 34
  return ui.row({ width = pixels, height = pixels, radius = 10, fill = fill, align = "center", justify = "center" }, {
    ui.glyph({ name = glyph, size = math.floor(pixels * 0.6), color = color or WHITE }),
  })
end

local function card(props, children)
  props.fill = props.fill or CARD
  props.radius = props.radius or 16
  props.padding = props.padding or 12
  return ui.column(props, children)
end

-- One of several, with a mark at the one of now.
local function choice(key, name, active, pick)
  return ui.row({ key = key, gap = 8, paddingV = 6, paddingH = 8, radius = 8, align = "center", onClick = pick }, {
    text({ text = name, flexGrow = 1, fontWeight = active and "semibold" or "normal" }),
    ui.glyph({ name = "check", size = 16, color = "primary", visible = active }),
  })
end

-- ── Alerts ──

local function alertCard(alert)
  local function answer(verdict)
    return function()
      answered[alert.id] = true
      local duration = noctalia.getConfig("answer_for") or "forever"
      run({ "answer", tostring(alert.id), verdict, "--for", duration })
      render()
    end
  end
  local key = alert.direction == "in" and "alert.incoming" or "alert.outgoing"
  local from = alert.via and noctalia.tr("alert.via", { via = alert.via }) .. " · " or ""
  local left = math.max(0, math.floor(alert.expires - os.time()))
  return card({ key = "alert" .. alert.id, gap = 8, border = ORANGE, borderWidth = 2 }, {
    ui.row({ gap = 10, align = "center" }, {
      icon(alert.icon, 32),
      ui.column({ flexGrow = 1, gap = 2 }, {
        text({ text = alert.app, fontWeight = "bold" }),
        text({ text = noctalia.tr(key, { server = alert.server, port = alert.port }), maxLines = 3 }),
      }),
      ui.row({ fill = ORANGE, radius = 9, paddingH = 8, paddingV = 4, align = "center" }, {
        text({ text = string.format("%d:%02d", left // 60, left % 60), color = WHITE, fontWeight = "semibold" }),
      }),
    }),
    small(from .. alert.process, "process"),
    ui.row({ gap = 8 }, {
      ui.button({ key = "deny", text = noctalia.tr("deny"), variant = "destructive", flexGrow = 1, onClick = answer("deny") }),
      ui.button({ key = "allow", text = noctalia.tr("allow"), variant = "primary", flexGrow = 1, onClick = answer("allow") }),
    }),
  })
end

-- ── The top ──

local function clock(left)
  return left >= 3600 and string.format("%d:%02d:%02d", left // 3600, left // 60 % 60, left % 60)
    or string.format("%d:%02d", left // 60, left % 60)
end

-- While everything that goes out is allowed.
local function pauseCard(status)
  local left = math.max(0, math.floor(status.paused_until - os.time()))
  return card({ key = "pause", gap = 8, border = PAUSED, borderWidth = 1 }, {
    ui.row({ gap = 10, align = "center" }, {
      tile("player-pause", PAUSED),
      ui.column({ flexGrow = 1, gap = 2 }, {
        text({ text = noctalia.tr("pause.running"), fontWeight = "semibold" }),
        text({ text = noctalia.tr("pause.text"), fontSize = 11, color = "on_surface_variant", maxLines = 3 }),
      }),
      text({ text = clock(left), fontWeight = "semibold" }),
    }),
    ui.button({
      key = "resume",
      text = noctalia.tr("pause.resume"),
      onClick = function()
        run({ "resume" })
      end,
    }),
  })
end

local function header(status)
  local listed = 0
  for _, list in ipairs(status.lists) do
    listed += list.enabled and 1 or 0
  end
  local function part(key, tip, child, grow)
    return ui.row({
      key = key,
      flexGrow = grow,
      fill = CARD,
      radius = 16,
      padding = 8,
      border = more == key and "primary" or nil,
      borderWidth = more == key and 1 or 0,
      onClick = toggle(key),
      tooltip = tip,
    }, { child })
  end
  local profile = ui.row({ gap = 10, align = "center" }, {
    tile("notebook", DOWN),
    ui.column({ gap = 0 }, {
      small(noctalia.tr("active_profile")),
      text({ text = status.profile or noctalia.tr("none"), fontWeight = "semibold", maxWidth = 170 }),
    }),
  })
  local row = ui.row({ gap = 8 }, {
    part(
      "mode",
      noctalia.tr("mode.label") .. ": " .. noctalia.tr("mode." .. status.mode),
      status.paused_until and tile("shield-pause", PAUSED)
        or tile(MODE_GLYPHS[status.mode] or "shield", MODE_COLORS[status.mode] or DOWN)
    ),
    part("profile", nil, profile, 1),
    part(
      "lists",
      noctalia.tr("lists"),
      listed > 0 and tile("world-off", DOWN) or tile("world-off", TRACK, "on_surface_variant")
    ),
  })

  local parts = { row }
  if more == "mode" then
    local rows = { small(noctalia.tr("mode.label")) }
    for _, mode in ipairs(MODES) do
      table.insert(
        rows,
        choice(mode, noctalia.tr("mode." .. mode), mode == status.mode, function()
          more = nil
          run({ "mode", mode })
          render()
        end)
      )
    end
    table.insert(rows, small(noctalia.tr("pause.label")))
    for _, minutes in ipairs(PAUSES) do
      local name = minutes == 60 and noctalia.tr("pause.hour") or noctalia.tr("pause.minutes", { count = minutes })
      table.insert(
        rows,
        choice("pause" .. minutes, name, false, function()
          more = nil
          run({ "pause", tostring(minutes) })
          render()
        end)
      )
    end
    table.insert(parts, card({ key = "modes", gap = 2 }, rows))
  elseif more == "profile" then
    local rows = {}
    local function pick(name)
      return function()
        more = nil
        run({ "profile", name })
        render()
      end
    end
    table.insert(rows, choice("none", noctalia.tr("none"), status.profile == nil, pick("none")))
    for index, name in ipairs(status.profiles) do
      table.insert(rows, choice("profile" .. index, name, name == status.profile, pick(name)))
    end
    table.insert(rows, choice("edit", noctalia.tr("edit"), false, window("profiles")))
    table.insert(parts, card({ key = "profiles", gap = 2 }, rows))
  elseif more == "lists" then
    local rows = {}
    for _, list in ipairs(status.lists) do
      table.insert(
        rows,
        ui.row({ key = "list" .. list.id, gap = 8, paddingV = 4, paddingH = 8, align = "center" }, {
          text({ text = list.name, flexGrow = 1 }),
          ui.toggle({
            checked = list.enabled,
            onChange = function(on)
              run({ "lists", on == "true" and "enable" or "disable", tostring(list.id) })
            end,
          }),
        })
      )
    end
    table.insert(rows, choice("edit", noctalia.tr(#rows > 0 and "edit" or "add_lists"), false, window("lists")))
    table.insert(parts, card({ key = "listed", gap = 2 }, rows))
  end
  return parts
end

-- ── The last five minutes ──

-- Of a number of a bar in the list.
local function isChosen(status, index)
  local bar = status.first_bar + index - 1
  return chosen ~= nil and bar >= chosen.from and bar <= chosen.to
end

local function choose(bar)
  return function()
    if not chosen then
      chosen = { from = bar, to = bar }
    elseif chosen.from == chosen.to and bar ~= chosen.from then
      chosen = { from = math.min(bar, chosen.from), to = math.max(bar, chosen.to) }
    elseif bar >= chosen.from and bar <= chosen.to then
      chosen = nil
    else
      chosen = { from = bar, to = bar }
    end
    render()
  end
end

local function chart(status)
  local bars = status.bars
  local up, down = 0, 0
  for _, bar in ipairs(bars) do
    up, down = math.max(up, bar.up), math.max(down, bar.down)
  end
  -- Each side in its own scale, as far more is received than sent. Little is still seen.
  local function height(bytes, most)
    return bytes > 0 and math.max(3, math.floor(HALF * bytes / most)) or 0
  end
  local function column(index)
    local bar = bars[index]
    local function side(bytes, most, color, justify)
      return ui.column({ height = HALF, justify = justify }, {
        ui.box({ width = 8, height = height(bytes, most), radius = 3, fill = color, visible = bytes > 0 }),
      })
    end
    -- Without gaps, so that each click meets one.
    return ui.column({
      key = "bar" .. index,
      flexGrow = 1,
      align = "center",
      onClick = choose(status.first_bar + index - 1),
      tooltip = "↑ " .. size(bar.up) .. "   ↓ " .. size(bar.down),
    }, {
      ui.column({ width = 8, gap = 2, radius = 3, fill = isChosen(status, index) and "on_surface/0.3" or TRACK }, {
        side(bar.up, up, UP, "end"),
        side(bar.down, down, DOWN, "start"),
      }),
    })
  end
  local columns = {}
  for index = 1, #bars do
    table.insert(columns, column(index))
  end
  return ui.column({ key = "chart", gap = 6 }, {
    ui.row({}, columns),
    ui.row({ align = "center", justify = "space_between" }, {
      small(noctalia.tr("since")),
      ui.row({ gap = 8 }, {
        text({ text = "↑ " .. size(up), fontSize = 11, fontWeight = "semibold", color = UP }),
        text({ text = "↓ " .. size(down), fontSize = 11, fontWeight = "semibold", color = DOWN }),
      }),
      small(noctalia.tr("now")),
    }),
  })
end

local function timer(app)
  local left = math.max(0, math.floor(app.timer["until"] - os.time()))
  local time = clock(left)
  local denies = app.timer.action == "deny"
  return ui.row({
    key = "timer",
    fill = denies and ORANGE or GREEN,
    radius = 9,
    paddingH = 8,
    paddingV = 4,
    gap = 6,
    align = "center",
    tooltip = noctalia.tr("end_rule"),
    onClick = function()
      run({ "rules", "delete", tostring(app.timer.rule) })
    end,
  }, {
    text({ text = time, color = WHITE, fontWeight = "semibold" }),
    ui.glyph({ name = denies and "circle-x" or "circle-check", size = 16, color = WHITE }),
  })
end

-- The limit that an app, or all of them together, has reached. One that blocks goes first.
local function reached(status, id)
  local found
  for _, limit in ipairs(status.limits or {}) do
    if limit.app == id and limit.enabled and limit.level == 100 and (limit.blocked or not found) then
      found = limit
    end
  end
  return found
end

local function limitSign(limit)
  local amounts = { used = size(limit.used), amount = size(limit.bytes) }
  return ui.row({ tooltip = noctalia.tr(limit.blocked and "limit.blocked" or "limit.reached", amounts) }, {
    ui.glyph({ name = "gauge", size = 16, color = limit.blocked and RED or ORANGE }),
  })
end

local function appRow(app, most, limit)
  local right
  if app.timer then
    right = timer(app)
  else
    local sum = app.sent_now + app.received_now
    local long = sum > 0 and math.max(4, METER * sum / most) or 0
    local sent = sum > 0 and math.floor(long * app.sent_now / sum) or 0
    right = ui.column({ gap = 3, align = "end" }, {
      text({ text = size(sum), fontSize = 11, fontWeight = "medium" }),
      ui.row({ width = METER, height = 6, radius = 3, fill = TRACK, justify = "end" }, {
        ui.box({ width = sent, height = 6, radius = 3, fill = UP, visible = sent > 0 }),
        ui.box({ width = long - sent, height = 6, radius = 3, fill = DOWN, visible = sum > 0 }),
      }),
    })
  end
  local parts = { icon(app.icon), text({ text = app.name, flexGrow = 1, fontWeight = "medium" }) }
  if limit then
    table.insert(parts, limitSign(limit))
  end
  table.insert(parts, right)
  return ui.row({ key = app.id, gap = 10, height = 30, align = "center" }, parts)
end

-- What each app sent and received in the bars that count.
local function busiest(status)
  local sums = {}
  for index, bar in ipairs(status.bars) do
    if not chosen or isChosen(status, index) then
      for id, one in pairs(bar.apps) do
        local sum = sums[id] or { 0, 0 }
        sum[1] += one[1]
        sum[2] += one[2]
        sums[id] = sum
      end
    end
  end
  local apps, most = {}, 1
  for _, app in ipairs(status.apps) do
    local sum = sums[app.id]
    if sum or app.timer then
      sum = sum or { 0, 0 }
      app.sent_now, app.received_now = sum[1], sum[2]
      most = math.max(most, sum[1] + sum[2])
      table.insert(apps, app)
    end
  end
  table.sort(apps, function(a, b)
    local left, right = a.sent_now + a.received_now, b.sent_now + b.received_now
    if left ~= right then
      return left > right
    end
    return a.id < b.id
  end)
  -- One with a timer is always shown.
  for index = APPS + 1, #apps do
    if apps[index].timer then
      table.insert(apps, APPS, table.remove(apps, index))
    end
  end
  return apps, most
end

local function activity(status)
  if chosen and chosen.to < status.first_bar then
    chosen = nil
  end
  local parts = { chart(status), ui.separator({ color = "on_surface/0.1" }) }
  local apps, most = busiest(status)
  for index = 1, math.min(APPS, #apps) do
    table.insert(parts, appRow(apps[index], most, reached(status, apps[index].id)))
  end
  local all = reached(status, nil)
  if all then
    table.insert(parts, ui.row({ gap = 10, align = "center" }, { limitSign(all), small(noctalia.tr("limit.all")) }))
  end
  if #apps == 0 then
    table.insert(parts, small(noctalia.tr("quiet")))
  end
  return card({ key = "activity", gap = 8, padding = 14 }, parts)
end

-- ── Below ──

local function denials(status)
  local count = status.denied_servers
  local parts = {
    ui.row({ key = "denied", gap = 10, align = "center", onClick = count > 0 and toggle("denied") or nil }, {
      ui.row({ minWidth = 34, height = 28, paddingH = 8, radius = 10, fill = count > 0 and RED or TRACK, align = "center", justify = "center" }, {
        text({ text = tostring(count), color = count > 0 and WHITE or "on_surface_variant", fontWeight = "bold" }),
      }),
      text({ text = noctalia.tr("denied"), flexGrow = 1, fontWeight = "semibold" }),
      ui.glyph({ name = more == "denied" and "chevron-down" or "chevron-right", size = 18, color = "on_surface_variant", visible = count > 0 }),
    }),
  }
  if more == "denied" then
    for index = 1, math.min(DENIALS, #status.denied) do
      local denial = status.denied[index]
      table.insert(
        parts,
        ui.row({ key = "denial" .. index, gap = 10, align = "center" }, {
          icon(denial.icon),
          ui.column({ flexGrow = 1, gap = 0 }, { text({ text = denial.app }), small(denial.server) }),
          small(noctalia.formatTime(noctalia.timeFormat(), denial.time)),
        })
      )
    end
  end
  return card({ key = "denials", gap = 8 }, parts)
end

local function day(status)
  local counts = status.day
  local function row(glyph, value, props)
    props.text = number(value) .. " ×"
    return ui.row({ gap = 6, align = "center", justify = "end" }, {
      ui.glyph({ name = glyph or "ban", size = 14, color = "on_surface_variant", visible = glyph ~= nil }),
      text(props),
    })
  end
  return ui.row({ key = "day", gap = 8 }, {
    card({ flexGrow = 1, gap = 4 }, {
      ui.row({ gap = 8, align = "start", justify = "space_between" }, {
        tile("square-x", TRACK, "on_surface_variant", 32),
        ui.column({ gap = 3, align = "end" }, {
          small(noctalia.tr("denied_day")),
          ui.row({ tooltip = noctalia.tr("by_lists") }, { row("world-off", counts.denied_by_lists, { fontWeight = "semibold" }) }),
          ui.row({ tooltip = noctalia.tr("by_rules") }, { row("hand-stop", counts.denied_otherwise, { fontWeight = "semibold" }) }),
        }),
      }),
      ui.separator({ color = "on_surface/0.15" }),
      row(nil, counts.denied_by_lists + counts.denied_otherwise, { fontSize = 17, fontWeight = "bold" }),
    }),
    ui.column({ width = 172, gap = 8 }, {
      card({ flexGrow = 1, padding = 10, justify = "center" }, {
        ui.row({ align = "center", justify = "space_between", tooltip = noctalia.tr("traffic_day") }, {
          tile("chart-bar", TRACK, "on_surface_variant", 32),
          ui.column({ gap = 0, align = "end" }, {
            text({ text = size(counts.sent) .. " ↑", fontWeight = "semibold" }),
            text({ text = size(counts.received) .. " ↓", fontWeight = "semibold" }),
          }),
        }),
      }),
      card({ flexGrow = 1, padding = 10, justify = "center" }, {
        ui.row({ align = "center", justify = "space_between" }, {
          tile("world-search", TRACK, "on_surface_variant", 32),
          ui.column({ gap = 0, align = "end" }, {
            small(noctalia.tr("lookups")),
            text({ text = number(counts.lookups) .. " ×", fontWeight = "semibold" }),
          }),
        }),
      }),
    }),
  })
end

local function footer(status)
  local function button(glyph, page, tip)
    return ui.button({
      key = page or "window",
      glyph = glyph,
      variant = "ghost",
      controlSize = "sm",
      tooltip = noctalia.tr(tip),
      onClick = window(page),
    })
  end
  local version = status and status.version and " " .. status.version or ""
  return ui.row({ key = "footer", align = "center", paddingH = 4 }, {
    text({ text = noctalia.tr("title") .. version, flexGrow = 1, fontWeight = "medium", color = "on_surface_variant" }),
    button("world", "map", "open"),
    button("list-check", "rules", "rules"),
    button("adjustments-horizontal", "settings", "preferences"),
  })
end

local function content(status)
  local parts = {}
  if failure then
    table.insert(parts, text({ text = failure, color = "error", maxLines = 3 }))
  end
  if not status or not status.running then
    table.insert(parts, text({ text = noctalia.tr(status and status.forbidden and "forbidden" or "stopped"), maxLines = 3 }))
    table.insert(parts, footer(nil))
    return parts
  end
  for _, key in ipairs(status.problems) do
    table.insert(parts, text({ text = noctalia.tr("problems." .. key), color = "error", maxLines = 3 }))
  end
  for _, alert in ipairs(status.alerts) do
    if not answered[alert.id] then
      table.insert(parts, alertCard(alert))
    end
  end
  if status.paused_until then
    table.insert(parts, pauseCard(status))
  end
  for _, part in ipairs(header(status)) do
    table.insert(parts, part)
  end
  table.insert(parts, activity(status))
  table.insert(parts, denials(status))
  table.insert(parts, day(status))
  table.insert(parts, footer(status))
  return parts
end

function render()
  if open then
    panel.render(ui.scroll({ key = "content", flexGrow = 1, gap = 10, align = "stretch" }, content(noctalia.state.get("status"))))
  end
end

noctalia.state.watch("status", function()
  render()
end)

function onOpen(_context)
  open, failure, answered, more, chosen = true, nil, {}, nil, nil
  render()
end

function onClose()
  open = false
end
