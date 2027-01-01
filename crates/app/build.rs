use std::{env, fs, path::PathBuf};

fn main() {
    // All icons, without a list that could be forgotten.
    let mut names: Vec<String> = fs::read_dir("data/icons")
        .expect("the icons")
        .map(|file| file.expect("an icon").file_name().into_string().expect("a plain name"))
        .collect();
    names.sort();
    let icon = |name: &String| {
        format!(
            "<file alias=\"scalable/actions/{name}\" preprocess=\"xml-stripblanks\">icons/{name}</file>\n"
        )
    };
    let id = "io.github.abdulrahman1s.LinuxSnitch";
    let list = format!(
        "<gresources>\n<gresource prefix=\"/io/github/abdulrahman1s/LinuxSnitch/icons\">\n{}\
         <file alias=\"scalable/apps/{id}.svg\">{id}.svg</file>\n</gresource>\n</gresources>\n",
        names.iter().map(icon).collect::<String>()
    );
    let path =
        PathBuf::from(env::var_os("OUT_DIR").expect("set by Cargo")).join("app.gresource.xml");
    fs::write(&path, list).expect("write the list of icons");
    glib_build_tools::compile_resources(
        &["data"],
        path.to_str().expect("a plain path"),
        "app.gresource",
    );
    println!("cargo::rerun-if-changed=data");
}
