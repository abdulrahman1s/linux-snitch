--!nonstrict
-- Runs `snitchctl watch --json`, which prints a line each second, and publishes what it
-- says as "status". Names of programs and servers in there come from others: they are
-- only ever shown, or given to a command as an argument of their own.

local SILENCE = 10 -- seconds without a line until it is started again

local silence = 0
local stream = 0 -- which one counts
local process = nil -- its number, to end it
local command = nil
local notify = nil
local asked = {} -- alerts that were shown as a notification

local UNITS = { "b", "kb", "mb", "gb", "tb" }

local function size(bytes)
  local unit = 1
  while bytes >= 999.5 and unit < #UNITS do
    bytes /= 1000
    unit += 1
  end
  local digits = (unit == 1 or bytes >= 99.95) and 0 or 1
  return noctalia.tr("unit." .. UNITS[unit], { amount = string.format("%." .. digits .. "f", bytes) })
end

local function rate(bytes)
  return noctalia.tr("unit.per_second", { amount = size(bytes) })
end

-- A notification is a place where text could look like something else.
local function plain(text)
  local result = string.gsub(tostring(text), "[%c<>&]", " ")
  local cut = utf8.offset(result, 81)
  return cut and string.sub(result, 1, cut - 1) .. "…" or result
end

local function gone(forbidden)
  noctalia.state.set("status", { running = false, forbidden = forbidden == true })
end

local function ask(alert)
  local key = alert.direction == "in" and "notify.incoming" or "notify.outgoing"
  noctalia.notify(
    noctalia.tr("notify.title", { app = plain(alert.app) }),
    noctalia.tr(key, { server = plain(alert.server), port = alert.port }),
    {
      actions = {
        { id = "allow", label = noctalia.tr("allow") },
        { id = "deny", label = noctalia.tr("deny") },
        { id = "default", label = noctalia.tr("open") },
      },
      onAction = "onAnswer",
      context = tostring(alert.id),
    }
  )
end

function onAnswer(id, alert)
  if id == "allow" or id == "deny" then
    local duration = noctalia.getConfig("answer_for") or "forever"
    noctalia.runAsync({ command, "answer", alert, id, "--for", duration }, function(result)
      if result.exitCode ~= 0 then
        noctalia.notifyError(noctalia.tr("failed"), plain(result.stderr))
      end
    end)
  else
    noctalia.runAsync({ noctalia.getConfig("window") or "linux-snitch" })
  end
end

local function take(line)
  local status = noctalia.json.decode(line)
  if type(status) ~= "table" then
    return
  end
  if not status.running then
    gone(status.forbidden)
    return
  end
  status.up_text, status.down_text = rate(status.up), rate(status.down)
  for _, app in ipairs(status.apps) do
    app.up_text, app.down_text = rate(app.up), rate(app.down)
  end
  local waiting = {}
  for _, alert in ipairs(status.alerts) do
    waiting[alert.id] = true
    if notify and not asked[alert.id] then
      ask(alert)
    end
  end
  asked = waiting
  noctalia.state.set("status", status)
end

local function start()
  command = noctalia.getConfig("command") or "snitchctl"
  notify = noctalia.getConfig("notify") == true
  silence = 0
  stream += 1
  if process ~= nil then
    noctalia.runAsync({ "kill", process })
    process = nil
  end
  local this = stream
  -- Only who shows alerts says so: the service waits for an answer then.
  local options = notify and "watch --json --alerts" or "watch --json"
  local quoted = "'" .. string.gsub(command, "'", "'\\''") .. "'"
  noctalia.runStream("echo $$; exec " .. quoted .. " " .. options, function(line)
    if this ~= stream then
      return
    end
    silence = 0
    if string.match(line, "^%d+$") then
      process = line
      return
    end
    take(line)
  end)
end

function update()
  -- Counted, not measured: the clock jumps when the computer sleeps.
  silence += 1
  if silence == SILENCE then
    gone()
    process = nil
    start()
  end
end

function onConfigChanged()
  if (noctalia.getConfig("command") or "snitchctl") ~= command or (noctalia.getConfig("notify") == true) ~= notify then
    start()
  end
end

noctalia.setUpdateInterval(1000)
gone()
start()
