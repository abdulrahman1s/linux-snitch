# The map
map = World map of connections
map-description = { $count ->
    [one] Connections to { $count } place
   *[other] Connections to { $count } places
}
map-zoom-in = Zoom in
map-zoom-out = Zoom out
map-connections = { $count ->
    [one] { $count } connection
   *[other] { $count } connections
}
map-more = { $count ->
    [one] and { $count } more place
   *[other] and { $count } more places
}
map-denied = Some were denied
