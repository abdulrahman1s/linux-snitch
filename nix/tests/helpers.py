# Who connects through another program.


def app_of(port):
    """The app of the newest connection to this port."""
    found = wait(lambda: [entry for entry in show("connections") if entry["port"] == port])
    return max(found, key=lambda entry: entry["last"])["app"]


with subtest("What a package manager starts belongs to it"):
    works(f"makepkg http://{SERVER}:80")
    names = {entry["app"]["id"] for entry in show("connections")}
    assert "packages:makepkg" in names, names

with subtest("Nix loads files itself"):
    machine.execute(scope(f"nix-prefetch-url http://{SERVER}:8080/nothing"))
    assert app_of(8080)["id"] == "packages:nix", app_of(8080)

with subtest("A program for Windows is not called wineserver"):
    machine.succeed("cp $(readlink -f /run/current-system/sw/bin/connect.exe) /home/alice/Tool.exe")
    wine = "su alice -c 'WINEDEBUG=-all WINEDLLOVERRIDES=mscoree,mshtml= {}'"
    machine.succeed(scope(wine.format("wineboot -i")), timeout=120)
    machine.succeed(scope(wine.format(f"wine /home/alice/Tool.exe {SERVER} 9100")), timeout=60)
    print(machine.succeed("ps axww -o pid,ppid,args | grep -iE 'wine|exe' | grep -v grep || true"))
    app = app_of(9100)
    assert app["name"] == "Tool", app
    assert app["id"] == "windows:/home/alice/Tool.exe", app
    assert app["icon"] == "/home/alice/Tool.exe", app
    # And as `C:`, in the letters that Wine uses.
    machine.succeed("mkdir -p /home/alice/.wine/drive_c/Tool; cp /home/alice/Tool.exe /home/alice/.wine/drive_c/Tool")
    machine.succeed("pkill wineserver; sleep 1")
    machine.succeed(scope(wine.format(f"wine C:/Tool/Tool.exe {SERVER} 9101")), timeout=60)
    app = app_of(9101)
    assert app["id"] == "windows:c:/tool/tool.exe", app
    machine.succeed(f"test -e '{app['icon']}'")

with subtest("A game of Steam has its name of today, not that of its folder"):
    steam = "/home/alice/.local/share/Steam"
    icon = f"{steam}/appcache/librarycache/42/{'a1' * 20}.jpg"
    machine.succeed(
        f"mkdir -p '{steam}/steamapps/common/Old Name' {steam}/appcache/librarycache/42",
        f"touch {icon}; mkfifo {steam}/steamapps/appmanifest_1.acf",
        "printf '\"AppState\"\n{\n\"appid\" \"42\"\n\"name\" \"New Name\"\n"
        f"\"installdir\" \"Old Name\"\n}}\n' > {steam}/steamapps/appmanifest_42.acf",
        "pkill wineserver; sleep 1",
        f"cp $(command -v quick-a) '{steam}/steamapps/common/Old Name/game'",
    )
    told = f"STEAM_COMPAT_INSTALL_PATH=\"{steam}/steamapps/common/Old Name\" wine"
    machine.succeed(scope(wine.format(f"{told} /home/alice/Tool.exe {SERVER} 9200")), timeout=60)
    works(f"su alice -c '\"{steam}/steamapps/common/Old Name/game\" tcp {SERVER} 9201 1 || true'")
    for port in 9200, 9201:
        app = app_of(port)
        assert (app["id"], app["name"]) == ("steam:Old Name", "New Name"), app
        assert app["icon"] == icon, app

with subtest("A sandbox of Flatpak is known by the name in it"):
    # Over TCP, as the program then lives until it is decided.
    machine.succeed("printf '[Application]\nname=org.example.Paint\n' > /home/alice/info")
    box = "bwrap --unshare-user --ro-bind /nix /nix --proc /proc --ro-bind /home/alice/info /.flatpak-info"
    works(f"su alice -c '{box} $(readlink -f $(command -v quick-b)) tcp {SERVER} 9300 1 || true'")
    app = app_of(9300)
    assert (app["id"], app["name"]) == ("app:org.example.Paint", "Paint"), app
