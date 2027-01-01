//! The window of linux-snitch. It shows what the service `snitchd` knows and passes on
//! what the user decides.

mod connection;
mod filter;
mod hints;
mod icons;
mod inspector;
mod limits;
mod log;
mod model;
mod notices;
mod notify;
mod origin;
mod palette;
mod period;
mod row;
mod shot;
mod sites;
mod style;
mod tree;
mod widgets;
mod window;

use adw::prelude::*;
use anyhow::{Context, Result};
use gtk::{gio, glib};
use snitch_core::{i18n, tr};
use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;
use window::Window;

pub const ID: &str = "io.github.abdulrahman1s.LinuxSnitch";

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Options {
    background: bool,
    demo: bool,
    /// Of the demo.
    transparent: bool,
    dark: Option<bool>,
    /// An app to open and choose, by a part of its name.
    app: Option<String>,
    /// One of [`window::PAGES`].
    page: Option<String>,
    group: Option<model::Group>,
    /// What to look for, with commas between.
    search: Option<String>,
    screenshot: Option<PathBuf>,
    size: Option<(i32, i32)>,
}

enum Command {
    Run(Options),
    Help,
    Version,
}

fn parse(arguments: impl Iterator<Item = String>) -> Result<Command, String> {
    let mut options = Options::default();
    let mut rest = arguments;
    while let Some(word) = rest.next() {
        let mut value = || rest.next().ok_or_else(|| tr!("option-value", option = word.as_str()));
        match word.as_str() {
            "--help" | "-h" => return Ok(Command::Help),
            "--version" | "-V" => return Ok(Command::Version),
            "--background" => options.background = true,
            "--demo" => options.demo = true,
            "--transparent" => options.transparent = true,
            "--dark" => options.dark = Some(true),
            "--light" => options.dark = Some(false),
            "--app" => options.app = Some(value()?),
            "--page" => {
                let page = value()?;
                if !window::PAGES.contains(&page.as_str()) {
                    return Err(tr!("option-page", pages = window::PAGES.join(", ")));
                }
                options.page = Some(page);
            }
            "--group" => {
                let name = format!("group-{}", value()?);
                let group = model::Group::ALL.into_iter().find(|group| group.key() == name);
                options.group = Some(group.ok_or_else(|| tr!("option-group"))?);
            }
            "--search" => options.search = Some(value()?),
            "--screenshot" => options.screenshot = Some(value()?.into()),
            "--size" => {
                let text = value()?;
                let size = text
                    .split_once('x')
                    .and_then(|(width, height)| Some((width.parse().ok()?, height.parse().ok()?)));
                options.size = Some(size.ok_or_else(|| tr!("option-size"))?);
            }
            _ => return Err(tr!("option-unknown", option = word.as_str())),
        }
    }
    // Never a picture of what the user really does.
    options.demo |= options.screenshot.is_some();
    Ok(Command::Run(options))
}

fn main() -> glib::ExitCode {
    let options = match parse(std::env::args().skip(1)) {
        Ok(Command::Run(options)) => options,
        Ok(Command::Help) => {
            println!("{}", tr!("usage"));
            return glib::ExitCode::SUCCESS;
        }
        Ok(Command::Version) => {
            println!("linux-snitch {}", env!("CARGO_PKG_VERSION"));
            return glib::ExitCode::SUCCESS;
        }
        Err(problem) => {
            eprintln!("linux-snitch: {problem}");
            return glib::ExitCode::FAILURE;
        }
    };
    if options.demo
        && let Err(problem) = demo(options.transparent)
    {
        eprintln!("linux-snitch: {problem:#}");
        return glib::ExitCode::FAILURE;
    }
    run(&options)
}

/// A service with invented data, in this process.
fn demo(transparent: bool) -> Result<()> {
    snitch_manage::look::use_demo(transparent);
    let folder = glib::mkdtemp(std::env::temp_dir().join("linux-snitch-XXXXXX"))
        .context("no folder for the demo")?;
    let socket = folder.join("socket");
    // SAFETY: nothing else runs yet that could read the environment.
    unsafe { std::env::set_var("LINUX_SNITCH_SOCKET", &socket) };
    std::thread::spawn({
        let socket = socket.clone();
        move || {
            if let Err(problem) = snitch_core::demo::serve(&socket) {
                eprintln!("linux-snitch: {problem}");
            }
        }
    });
    for _ in 0..100 {
        if socket.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    DEMO.with_borrow_mut(|demo| *demo = Some(folder));
    snitch_manage::ask::use_demo("http://localhost:11434/v1", false);
    Ok(())
}

/// Pictures of it are published, so it must not show anything of whoever takes them.
pub fn is_demo() -> bool {
    DEMO.with_borrow(Option::is_some)
}

thread_local! {
    static DEMO: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
}

fn run(options: &Options) -> glib::ExitCode {
    let mut flags = gio::ApplicationFlags::HANDLES_COMMAND_LINE;
    if options.demo {
        flags |= gio::ApplicationFlags::NON_UNIQUE;
    }
    let app = adw::Application::builder().application_id(ID).flags(flags).build();
    let window: Rc<RefCell<Option<Rc<Window>>>> = Rc::default();
    app.connect_startup(|_| {
        gio::resources_register_include!("app.gresource").expect("it is part of the program");
        let rtl = i18n::start(None).right_to_left;
        gtk::Widget::set_default_direction(if rtl {
            gtk::TextDirection::Rtl
        } else {
            gtk::TextDirection::Ltr
        });
        if let Some(display) = gtk::gdk::Display::default() {
            let icons = gtk::IconTheme::for_display(&display);
            icons.add_resource_path("/io/github/abdulrahman1s/LinuxSnitch/icons");
            // Not every desktop tells its apps about these.
            icons.add_search_path("/var/lib/flatpak/exports/share/icons");
            icons.add_search_path(glib::user_data_dir().join("flatpak/exports/share/icons"));
        }
        gtk::Window::set_default_icon_name(ID);
        style::start();
    });
    // Also called for a second start of the program, which then ends at once.
    app.connect_command_line(move |app, line| {
        let arguments = line.arguments().into_iter().skip(1);
        let arguments = arguments.map(|word| word.to_string_lossy().into_owned());
        let Ok(Command::Run(options)) = parse(arguments) else {
            return glib::ExitCode::FAILURE;
        };
        if let Some(dark) = options.dark {
            let scheme =
                if dark { adw::ColorScheme::ForceDark } else { adw::ColorScheme::ForceLight };
            adw::StyleManager::default().set_color_scheme(scheme);
        }
        let mut window = window.borrow_mut();
        let first = window.is_none();
        let window = window.get_or_insert_with(|| Window::new(app, &options));
        if options.background {
            if first {
                window.stay();
            }
        } else {
            window.present(&options);
        }
        glib::ExitCode::SUCCESS
    });
    let code = app.run();
    // Only now, as the demo may have been used until the end.
    if let Some(folder) = DEMO.with_borrow_mut(Option::take) {
        let _ = std::fs::remove_file(folder.join("socket"));
        let _ = std::fs::remove_dir(folder);
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options(words: &str) -> Result<Options, String> {
        match parse(words.split_whitespace().map(str::to_owned)) {
            Ok(Command::Run(options)) => Ok(options),
            Ok(_) => Err("no options".into()),
            Err(problem) => Err(problem),
        }
    }

    #[test]
    fn arguments() {
        assert_eq!(options(""), Ok(Options::default()));
        let shot = options("--screenshot a.png --size 800x600 --dark").unwrap();
        assert!(shot.demo, "a picture is never of real data");
        assert_eq!((shot.size, shot.dark), (Some((800, 600)), Some(true)));
        for wrong in ["--size 800", "--size", "--other", "--page nowhere"] {
            assert!(options(wrong).is_err(), "{wrong}");
        }
    }
}
