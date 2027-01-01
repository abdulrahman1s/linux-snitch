--!nonstrict
-- The traffic of this computer, and how many connections wait for an answer.

local PANEL = "abdulrahman1s/linux-snitch:panel"
-- Noctalia knows it only in `update`, not when the state changes.
local vertical = false
local PAUSED = "#e08a00"
-- Of ten seconds each.
local BARS = 12
local HEIGHT = 20

-- Sent and received.
local COLORS = {
  -- As in the panel.
  classic = { "#e573f7", "#1a8cff" },
  accent = { "tertiary", "primary" },
  mono = { "on_surface", "on_surface/0.6" },
  ocean = { "#2dd4bf", "#3b82f6" },
  sunset = { "#fb7185", "#f59e0b" },
  forest = { "#84cc16", "#22a06b" },
}

local function colors()
  local name = noctalia.getConfig("colors")
  if name == "own" then
    return noctalia.getConfig("color_up") or "tertiary", noctalia.getConfig("color_down") or "primary"
  end
  local pair = COLORS[name] or COLORS.classic
  return pair[1], pair[2]
end

-- How full it is, from 0 to 1: each seventh is about three times as much as the one before.
local function level(rate)
  return math.clamp(math.ceil(math.log(math.max(rate, 1) / 300, 3)), 0, 7) / 7
end

local function meter(status, up, down, round)
  local count = vertical and 5 or 7
  local function row(rate, color, key)
    local cells, full = {}, math.ceil(level(rate) * count)
    for index = 1, count do
      cells[index] = ui.box({
        width = round and 4 or 3,
        height = round and 4 or 8,
        radius = round and 2 or 1,
        fill = index <= full and color or "on_surface/0.2",
      })
    end
    return ui.row({ key = key, gap = vertical and round and 1 or 2 }, cells)
  end
  return ui.column({ key = "meter", gap = round and 4 or 1 }, { row(status.up, up, "sent"), row(status.down, down, "received") })
end

-- The last ones, each from 0 to 1. Small ones stay visible beside large ones.
local function history(status)
  local first, most = math.max(1, #status.bars - (vertical and 6 or BARS) + 1), 1
  for index = first, #status.bars do
    most = math.max(most, status.bars[index].up, status.bars[index].down)
  end
  local sent, received = {}, {}
  for index = first, #status.bars do
    table.insert(sent, math.sqrt(status.bars[index].up / most))
    table.insert(received, math.sqrt(status.bars[index].down / most))
  end
  return sent, received
end

-- As in the window: what is sent goes up from the middle, what is received down.
local function bars(status, up, down)
  local sent, received = history(status)
  local half, columns = HEIGHT / 2, {}
  local function bar(value, color, align)
    local fill = ui.box({ width = 3, height = math.max(1, math.floor(value * half + 0.5)), radius = 1, fill = color })
    return ui.column({ width = 3, height = half, justify = align }, { fill })
  end
  for index = 1, #sent do
    columns[index] = ui.column({ key = "bar" .. index }, { bar(sent[index], up, "end"), bar(received[index], down, "start") })
  end
  return ui.row({ key = "bars", gap = 1 }, columns)
end

local function graph(status, up, down)
  local sent, received = history(status)
  return ui.graph({
    key = "graph",
    width = vertical and 24 or 48,
    height = HEIGHT,
    values = received,
    values2 = sent,
    color = down,
    color2 = up,
    lineWidth = 1.5,
    fillOpacity = 0.25,
  })
end

-- Where a rate with its unit has no room.
local function short(rate)
  for _, unit in ipairs({ "", "K", "M", "G" }) do
    if rate < 999.5 or unit == "G" then
      return string.format(rate < 9.95 and unit ~= "" and "%.1f%s" or "%.0f%s", rate, unit)
    end
    rate /= 1000
  end
  return ""
end

local function rates(status, up, down, pills)
  local show = noctalia.getConfig("show") or "both"
  local lines = {}
  local function line(key, arrow, rate, text, color)
    if show ~= "both" and show ~= key then
      return
    end
    local size = (vertical or show == "both") and 9 or 12
    local label = ui.label({ key = key, text = vertical and short(rate) or text, color = color, fontSize = size, fontWeight = "semibold" })
    if pills then
      -- Side by side, and as wide as the longest, so that the bar does not move.
      label = ui.row({ key = key, gap = 2, paddingH = vertical and 3 or 6, paddingV = 2, radius = 7, minWidth = vertical and 0 or 74, align = "center", fill = color .. (color:sub(1, 1) == "#" and "33" or "/0.2") }, {
        ui.glyph({ name = arrow, size = 11, color = color, visible = not vertical }),
        ui.label({ text = vertical and short(rate) or text, fontSize = vertical and 8 or 10, fontWeight = "semibold", flexGrow = 1 }),
      })
    end
    table.insert(lines, label)
  end
  line("up", "arrow-up", status.up, status.up_text, up)
  line("down", "arrow-down", status.down, status.down_text, down)
  if #lines == 0 then
    return nil
  end
  if pills then
    return (vertical and ui.column or ui.row)({ key = "rates", gap = 4, align = "center" }, lines)
  end
  return ui.column({ key = "rates", align = vertical and "center" or "end", minWidth = vertical and 0 or 52 }, lines)
end

-- Like the widgets of Noctalia for memory and processor: a symbol, then the number. What needs
-- the user takes the place of the first symbol, so that it needs no room of its own.
local function compact(status, glyph, color)
  local show = noctalia.getConfig("show") or "both"
  local parts = {}
  for _, one in ipairs({ { "down", "download", status.down }, { "up", "upload", status.up } }) do
    if show == "both" or show == one[1] then
      local first = #parts == 0 and color ~= "on_surface"
      table.insert(
        parts,
        ui.row({ key = one[1], gap = 4, align = "center" }, {
          ui.glyph({ name = first and glyph or one[2], size = 16, color = first and color or "on_surface" }),
          ui.label({ text = short(one[3]), fontSize = vertical and 9 or 13.5 }),
        })
      )
    end
  end
  return parts
end

local function render(status)
  local running = status ~= nil and status.running == true
  local waiting = running and #status.alerts or 0
  local problem = running and #status.problems > 0
  local color = "on_surface"
  local glyph = noctalia.getConfig("glyph") or "circle-check"
  if not running then
    glyph, color = "shield-off", "on_surface_variant"
  elseif waiting > 0 then
    glyph, color = "shield-question", "primary"
  elseif problem then
    glyph, color = "shield-exclamation", "error"
  elseif status.paused_until then
    glyph, color = "shield-pause", PAUSED
  end

  local parts = {}
  local style = noctalia.getConfig("style") or "meter"
  if running and style == "compact" then
    parts = compact(status, glyph, color)
  elseif running then
    local up, down = colors()
    table.insert(parts, rates(status, up, down, style == "pills"))
    if style == "meter" or style == "dots" then
      table.insert(parts, meter(status, up, down, style == "dots"))
    elseif style == "bars" and #status.bars > 0 then
      table.insert(parts, bars(status, up, down))
    elseif style == "graph" and #status.bars > 1 then
      table.insert(parts, graph(status, up, down))
    end
  end
  -- Something has to be there to click on, and what needs the user is always shown.
  local icon = noctalia.getConfig("icon") ~= false or color ~= "on_surface"
  if #parts == 0 or icon and style ~= "compact" then
    table.insert(parts, ui.glyph({ key = "glyph", name = glyph, size = 16, color = color }))
  end
  if waiting > 0 and style ~= "compact" then
    table.insert(
      parts,
      ui.row({ key = "waiting", fill = "error", radius = 8, paddingH = 5, align = "center" }, {
        ui.label({ text = tostring(waiting), color = "on_error", fontWeight = "bold", fontSize = 11 }),
      })
    )
  end
  local container = vertical and ui.column or ui.row
  barWidget.render(container({ gap = 6, align = "center" }, parts))

  if not running then
    barWidget.setTooltip(noctalia.tr(status and status.forbidden and "forbidden" or "stopped"))
    return
  end
  local rows = {
    { noctalia.tr("mode.label"), noctalia.tr("mode." .. status.mode) },
    { noctalia.tr("profile"), status.profile or noctalia.tr("none") },
    { noctalia.tr("sent"), status.up_text },
    { noctalia.tr("received"), status.down_text },
  }
  if status.paused_until then
    local left = math.max(0, math.floor(status.paused_until - os.time()))
    table.insert(rows, 1, { noctalia.tr("pause.running"), noctalia.tr("pause.left", { time = string.format("%d:%02d", left // 60, left % 60) }) })
  end
  if waiting > 0 then
    table.insert(rows, { noctalia.tr("waiting"), tostring(waiting) })
  end
  for index = 1, math.min(3, #status.apps) do
    local app = status.apps[index]
    table.insert(rows, { app.name, "↑ " .. app.up_text .. "  ↓ " .. app.down_text })
  end
  for _, key in ipairs(status.problems) do
    table.insert(rows, { noctalia.tr("problem"), noctalia.tr("problems." .. key) })
  end
  barWidget.setTooltip(rows)
end

noctalia.state.watch("status", render)

function onClick()
  noctalia.togglePanel(PANEL)
end

function onRightClick()
  noctalia.runAsync({ noctalia.getConfig("window") or "linux-snitch" })
end

function update()
  -- The rest comes from the service.
  noctalia.setUpdateInterval(60000)
  vertical = barWidget.isVertical()
  render(noctalia.state.get("status"))
end
