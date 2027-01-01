# What programs, servers and ports are for. One or two sentences: what it does, and what
# stops working without it, if that is known. Which of them are meant is in
# crates/core/src/about.rs. Say “usually” where a server or a port has several uses.
about = What it is for
about-line = { $name }: { $text }

# Programs of the system
about-program-names = Looks up the addresses of servers for all apps. If it is denied, almost nothing on the internet works.
about-program-clock = Sets the clock of this computer. If it is denied, the clock slowly becomes wrong.
about-program-network = Connects this computer to networks, and may check whether the internet is reachable. If it is denied, you may lose the network.
about-program-discovery = Finds printers and other devices in your network, and tells them about this computer. It needs no server on the internet.
about-program-printing = Prints, and looks for printers in your network. If it is denied, network printers stop working.
about-program-firmware = Gets firmware updates for the devices in this computer. If it is denied, you may miss security fixes.
about-program-packagekit = Looks for, downloads and installs updates for the app store of your desktop. If it is denied, updates may fail there.
about-program-updates = Downloads updates, or the lists of them, at fixed times. If it is denied, you may miss security fixes.
about-program-packages = Installs and updates software. If it is denied, both fail.
about-program-aur = Builds packages from recipes of the Arch User Repository, which anybody can write. If it is denied, they cannot be installed or updated.
about-program-wine = Runs programs for Windows. They connect through a process that they share, so it is not always known which one it is.
about-program-game = A game from Steam. If it is denied, playing with others and saving in the cloud may fail.
about-program-store = Shows, installs and updates apps. If it is denied, you may miss updates.
about-program-snap = Installs snap apps, and updates them by itself. If it is denied, they stay as they are.
about-program-flatpak = Installs and updates Flatpak apps. If it is denied, they stay as they are.
about-program-nix = Downloads and builds packages for Nix. If it is denied, installing and updating usually fail.
about-program-location = Tells apps where you are. For this it may send the names of Wi-Fi networks nearby to a location service.
about-program-tailscale = Connects your own devices with each other through Tailscale. If it is denied, they cannot reach each other that way.
about-program-vpn = Keeps up a VPN. If it is denied, the VPN does not connect, and maybe nothing else does either.
about-program-containers = Runs containers and downloads images for them. If it is denied, downloads fail, and ports of containers may not be reachable.
about-program-ssh-server = Lets people log in to this computer over the network. If it is denied, you cannot reach it with SSH.
about-program-motd = Gets news from Ubuntu for the text after the login in a terminal. Nothing else needs it.
about-program-crash-reports = Sends reports about crashed programs to the distribution. Nothing stops working without it.
about-program-web-server = Serves websites from this computer. If it is denied, others cannot open them.
about-program-file-server = Shares folders with other computers, as Windows does. If it is denied, they cannot open them.
about-program-certificates = Renews the certificates of websites on this computer. If it is denied, they expire after a while.
about-program-sound = Handles sound and video on this computer. It needs the network only for speakers and streams there.
about-program-kernel = Linux itself. Usually this is a VPN such as WireGuard, a network drive, or an answer to a ping.

# Commands
about-program-transfer = Sends or downloads data for a command or a script. Who started it says more than its name.
about-program-git = Gets and sends the source code of projects. If it is denied, it only works with what is already here.
about-program-ssh = Logs in to another computer, or carries data for programs such as git.
about-program-rsync = Copies files between computers, often for a backup.
about-program-ping = Checks whether another computer answers. Nothing else needs it.
about-program-lookup = Looks up the addresses of servers, usually to find a problem. Nothing else needs it.
about-program-interpreter = Runs programs that are written in this language. Its name does not say which one is running.

# Apps
about-program-browser = Opens websites. By itself it also looks for updates and lists of dangerous sites, and may send usage data.
about-program-mail = Gets and sends your mail. Messages may also load pictures from other servers, which tells their senders that you read them.
about-program-chat = Sends and receives messages and calls. If it is denied, they do not arrive.
about-program-steam = Downloads games, and connects you with the shop and friends. If it is denied, only games that work offline can be played.
about-program-spotify = Plays music from the internet. If it is denied, only what you downloaded plays.
about-program-code = Edits source code. It connects for updates, extensions and usage data, and extensions make connections of their own.
about-program-office = Needs the network only to look for updates and to open files on servers. Documents on this computer work without it.
about-program-weather = Gets the forecast for your places. If it is denied, it shows none.
about-program-maps = Loads maps and searches for places. If it is denied, the map stays empty.
about-program-phone = Connects your phone and this computer in the local network. If it is denied, they do not find each other.
about-program-cloud = Keeps files the same here and on your Nextcloud server. If it is denied, changes stay on this computer.
about-program-syncthing = Keeps folders the same on your devices, directly from one to the other. If it is denied, changes stay on this computer.
about-program-torrent = Exchanges files with many unknown computers around the world. That is how BitTorrent works.
about-program-tor = Hides where you connect from, by way of other computers. If it is denied, apps that use Tor have no connection.

# Servers of Linux distributions and desktops
about-server-connectivity = Only tells whether the internet is reachable. If it is denied, your desktop or browser may say that there is no internet.
about-server-distribution = Belongs to a Linux distribution, and usually delivers its packages and updates. If it is denied, installing and updating may fail.
about-server-ubuntu-news = News from Ubuntu for the text after the login in a terminal. The request tells the version of the system and the processor. Nothing else needs it.
about-server-ubuntu-reports = Collects crash reports and usage data for Ubuntu. Nothing stops working without it.
about-server-firmware = Firmware updates for computers and devices, from the makers. If it is denied, you may miss security fixes.
about-server-snap = The store for snap apps. If it is denied, they cannot be installed or updated.
about-server-flathub = The store for Flatpak apps. If it is denied, they cannot be installed or updated from there.
about-server-debug = Details about programs that developers need to find errors. Only debuggers ask for them.
about-server-reviews = Reviews of apps, which stores such as GNOME Software show. Installing works without it.
about-server-gnome-extensions = Extensions for the GNOME desktop, and their updates. Those you have keep working without it.

# Servers of browsers
about-server-browser-updates = Updates for a browser or its parts. If it is denied, you may miss security fixes.
about-server-safe-browsing = Lists of dangerous websites and downloads. If it is denied, your browser may not warn you about them.
about-server-mozilla-services = Services of Firefox and Thunderbird, such as settings, sync and messages from websites. If it is denied, some of these fail.
about-server-mozilla-addons = Extensions for Firefox, and their updates. Those you have keep working without it.
about-server-browser-reports = Collects usage data or crash reports of a browser. Nothing stops working without it.

# Networks that deliver for others
about-server-akamai = Akamai delivers files for many websites and apps. The name does not say for which one, and something may stop working if it is denied.
about-server-cloudflare = Cloudflare stands in front of many websites and protects them. The name does not always say which one is meant.
about-server-cloudflare-hosting = Websites and programs of customers of Cloudflare. Anyone can have a name there.
about-server-fastly = Fastly delivers files for many websites and apps. The name does not say for which one, and something may stop working if it is denied.
about-server-cloudfront = Amazon delivers files for many websites and apps from here. The name does not say for which one, and something may stop working if it is denied.
about-server-aws = Computers and storage that Amazon rents out. Anyone can be behind it, so look at which program connects.
about-server-azure = Computers and storage that Microsoft rents out. Anyone can be behind it, so look at which program connects.
about-server-google-network = One of Google's own servers. The name does not say which service it is for, such as Search or YouTube.
about-server-google-content = Files from Google, such as pictures of accounts, or servers of customers of Google. Anyone can be behind the latter.
about-server-google-static = Pictures, scripts and other parts of Google's sites, and of others that use them. If it is denied, pages may look broken.
about-server-google-services = Services of Google that many apps and websites use. What fails without it depends on the app.
about-server-google-push = Brings messages to Chrome and its relatives while no page is open. If it is denied, notifications of websites may not arrive.
about-server-fonts = Fonts from Google for websites. If it is denied, pages show other fonts.
about-server-script-library = Scripts and styles that many websites share. If it is denied, some pages do not work.
about-server-captcha = Checks that a visitor is a person. If it is denied, you may not get into some websites.

# Measuring and advertising
about-server-analytics = Measures how people use websites or apps. It can usually be denied without a loss.
about-server-tag-manager = Loads scripts into websites, mostly for statistics and advertising. Few pages need it to work.
about-server-advertising = Shows advertising, or measures its success. It can usually be denied without a loss.
about-server-error-reports = Collects reports about errors in websites and apps for their developers. It can usually be denied without a loss.
about-server-microsoft-telemetry = Collects usage data of Microsoft programs such as Visual Studio Code. They usually work without it.

# Apps and sites
about-server-steam = Steam's shop, friends and sign-in. If it is denied, Steam only works offline.
about-server-steam-downloads = Delivers games and updates for Steam. If it is denied, downloads may fail.
about-server-spotify = Music, covers and accounts of Spotify. If it is denied, Spotify may not play.
about-server-vscode-updates = Updates for Visual Studio Code. If it is denied, you may miss security fixes.
about-server-vscode-extensions = Extensions for Visual Studio Code and editors like it, and their updates. Those you have keep working without it.
about-server-vscode-experiments = Decides which trial features Visual Studio Code shows. The editor works without it.
about-server-github = Hosts the source code of many projects, and downloads of programs. Editors and package managers use it too.
about-server-github-content = Files and pictures from projects on GitHub. Anyone can publish there.
about-server-github-copilot = Suggestions from the AI of GitHub. Your editor sends parts of your code to it.
about-server-code-hosting = Hosts the source code of many projects. If it is denied, getting and sending code fails.
about-server-developer-packages = Libraries for programming languages. If it is denied, installing them or building programs may fail.
about-server-container-images = Images for containers. If it is denied, new ones cannot be downloaded.
about-server-chat = Messages, calls and pictures of a messenger. If it is denied, they may not arrive.
about-server-youtube = Videos and preview pictures of YouTube. If it is denied, they do not load, also inside of other websites.
about-server-facebook = Pictures and videos of Facebook and Instagram. If it is denied, they do not load.
about-server-facebook-buttons = Buttons and sign-in of Facebook in other websites, which also tell it what you visit. Few pages need them.
about-server-netflix = Films and series of Netflix. If it is denied, they do not play.
about-server-wikimedia = Pictures and other files of Wikipedia. If it is denied, articles have none.
about-server-gravatar = Pictures of people who write comments or code. If it is denied, they are missing.
about-server-openstreetmap = Free maps and the search for places, used by many apps. If it is denied, their maps stay empty.
about-server-weather = Weather forecasts for apps. If it is denied, they show none.
about-server-location = Finds out where you are from the Wi-Fi networks nearby. If it is denied, apps may not know your place.
about-server-own-address = Tells a program your public address, and often the city that belongs to it. Few programs really need this.
about-server-libreoffice = The project behind LibreOffice, which also tells it about new versions. Documents work without it.
about-server-nextcloud = Apps, updates and notifications for Nextcloud servers. Your files are not stored there.
about-server-thunderbird = Settings and updates for Thunderbird. Your mail does not pass through it.
about-server-microsoft-login = Signs you in to a Microsoft account. If it is denied, signing in fails.
about-server-payment = Handles payments for shops. If it is denied, you may not be able to pay.
about-server-ai = A service with artificial intelligence. What you write in an app or a website that uses it is sent there.
about-server-tailscale = Connects the devices of a Tailscale network with each other. If it is denied, they may not find each other.
about-server-tailscale-logs = Collects logs of Tailscale to solve problems. The network itself works without it.

# What the internet needs
about-server-certificates = Says whether certificates of websites are still valid. If it is denied, some programs become slow or refuse to connect.
about-server-certificate-issuer = Issues certificates for websites. Only computers that serve websites need it.
about-server-names = Looks up the addresses of servers. If it is denied, programs that rely on it find no servers.
about-server-clock = Tells the exact time. If it is denied, the clock may slowly become wrong.

# Ports
about-port-names = Usually looks up the addresses of servers. If it is denied, programs may find no servers.
about-port-clock = Usually asks for the exact time. If it is denied, the clock may slowly become wrong.
about-port-dhcp = Usually asks the router for an address in the network. If it is denied, this computer may lose the network.
about-port-discovery = Usually looks for devices in your own network, such as printers, televisions and speakers. If it is denied, they may not be found.
about-port-ssh = Usually logs in to another computer, or exchanges code with git.
about-port-mail-out = Usually sends mail. If it is denied, messages are not sent.
about-port-mail-in = Usually gets mail. If it is denied, new messages do not arrive.
about-port-printing = Usually talks to a printer. If it is denied, printing may fail.
about-port-files = Usually opens folders on another computer in the network.
about-port-calls = Usually prepares a call or a direct connection between two people. If it is denied, calls may fail.
about-port-vpn = Usually a VPN with WireGuard. If it is denied, the VPN does not connect.
about-port-torrent = Usually exchanges files with other people through BitTorrent.
about-port-web = Usually the web without encryption. Others on the way can read and change what is sent.
about-port-ping = Messages that networks use to report problems, such as ping.
