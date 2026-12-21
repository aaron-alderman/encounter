// Pinned application source, data and ahead-of-time instructions.
use crate::{Result, application::{Application, StylesPhase, validate_path}, fail, process::{Meter, Programme}, rel, nonce::nonce};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

const KIND: &str = "EncounterApplicationImage";
pub(crate) const FORMAT: &str = "encounter/application-image/2";
pub(crate) const NATIVE_WEB_FORMAT: &str = "encounter/application-image/4";
const PROGRAMME_KIND: &str = "EncounterCompiledProgramme";
const LIMIT: u64 = 64_000_000;

pub(crate) fn runtime_pin() -> Result<String> {
    // On Linux this resolves the actual running executable even after a
    // rebuild has replaced its original pathname.
    Ok(rel::hash(fs::read("/proc/self/exe")?))
}

struct NativeWebStartup {
    entry: String,
    phase: StylesPhase,
    contract: Value,
}

fn native_web_startup(app: &Application) -> Result<NativeWebStartup> {
    let facts = rel::Facts::parse(include_str!("../spec/platform.rel"))?;
    let subject = "native-web-startup";
    let required = [
        ("version", "encounter/native-web-startup/1"), ("environment", "native-http"),
        ("styleEntry", "declared-or-unique"), ("buildStyleInputs", "declared-datasets"),
        ("bootStyleInputs", "declared-and-launch-datasets"), ("styleFallback", "none"),
        ("programmePreparation", "build"), ("programmeMaterialization", "boot"),
        ("stateBinding", "launch-store-at-boot"), ("readiness", "listener-after-store-bind"),
    ];
    if facts.0.iter().filter(|[s, _, _]| s == subject).count() != required.len() + 1 {
        return Err(fail("native browser startup profile requires its exact fields"));
    }
    for (field, implemented) in required {
        if facts.one(subject, field)? != implemented {
            return Err(fail(format!("unsupported native browser startup field {field}")));
        }
    }
    let default_phase = StylesPhase::parse(facts.one(subject, "defaultStylesPreparation")?)?;
    let phase = app.browser_styles_phase.unwrap_or(default_phase);
    let entry = app.resolved_browser_styles_entry()?.to_owned();
    let mut contract = facts.0.iter().filter(|[s, _, _]| s == subject)
        .map(|[_, field, value]| (field.clone(), json!(value))).collect::<serde_json::Map<_, _>>();
    contract.insert("styleEntrySelected".to_owned(), json!(entry));
    contract.insert("stylePreparation".to_owned(), json!(phase.name()));
    let inputs = match phase {
        StylesPhase::Build => facts.one(subject, "buildStyleInputs")?,
        StylesPhase::Boot => facts.one(subject, "bootStyleInputs")?,
    };
    contract.insert("styleInputsSelected".to_owned(), json!(inputs));
    Ok(NativeWebStartup { entry, phase, contract: Value::Object(contract) })
}

pub fn build(root: &Path, declaration: &str, output: &Path) -> Result<String> {
    crate::package::check(root)?;
    crate::package::check_path(output)?;
    let (app, files) = Application::capture(root, declaration)?;
    if !app.has_browser_abi() && app.uses_native_startup() {
        return Err(fail("browser stylesheet preparation requires the native browser application entries"));
    }
    let startup = (app.uses_native_startup() || app.has_browser_abi() && app.resolved_browser_styles_entry().is_ok())
        .then(|| native_web_startup(&app)).transpose()?;
    let mut meter = Meter::new(20_000_000);
    let mut admitted = app.admit(&mut meter)?;
    let prepared_styles = match &startup {
        Some(startup) if startup.phase == StylesPhase::Build => {
            app.bind_browser_entry(&mut admitted, &startup.entry)?;
            Some(app.render_browser_styles(&admitted, &startup.entry, &mut meter.clone())?)
        }
        _ => None,
    };
    let programme = admitted.compiled();
    let programme_sha256 = rel::hash(rel::encode(&programme, PROGRAMME_KIND)?);
    let files = files.into_iter().map(|(path, text)| {
        let sha256 = rel::hash(&text);
        (path, json!({"text":text,"sha256":sha256}))
    }).collect::<BTreeMap<_, _>>();
    let mut image = json!({
        "format":FORMAT,"runtimeSha256":runtime_pin()?,"basis":app.basis,
        "declaration":declaration,"files":files,"programme":programme,"programmeSha256":programme_sha256
    });
    if let Some(startup) = startup {
        image["format"] = json!(NATIVE_WEB_FORMAT);
        image["startup"] = startup.contract;
        if let Some(styles) = prepared_styles {
            image["browserStyles"] = json!({"entry":startup.entry,"text":styles,"sha256":rel::hash(&styles)});
        }
    }
    let text = rel::encode(&image, KIND)?;
    if text.len() as u64 > LIMIT { return Err(fail("application image size limit")); }
    publish(output, text.as_bytes())?;
    Ok(rel::hash(text))
}

fn publish(output: &Path, bytes: &[u8]) -> Result<()> {
    let parent = output.parent().filter(|path| !path.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let stage = parent.join(format!(".encounter-image-{}", nonce()?));
    let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&stage)?;
    let result = (|| -> Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::hard_link(&stage, output)?;
        Ok(())
    })();
    let removed = fs::remove_file(stage);
    result?;
    removed?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

fn string<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value[key].as_str().ok_or_else(|| fail(format!("missing application image field {key}")))
}

pub(crate) enum LoadedStyles {
    AtBoot(String),
    Prepared { entry: String, text: String },
}

impl LoadedStyles {
    pub(crate) fn entry(&self) -> &str {
        match self {
            Self::AtBoot(entry) | Self::Prepared { entry, .. } => entry,
        }
    }
}

pub struct LoadedImage {
    pub app: Application,
    pub programme: Programme,
    pub meter: Meter,
    pub(crate) browser_styles: Option<LoadedStyles>,
}

pub fn load(path: &Path, expected: &str) -> Result<LoadedImage> {
    crate::package::check_path(path)?;
    let package_root = path.canonicalize()?.parent().ok_or_else(|| fail("missing image package directory"))?.to_path_buf();
    crate::package::check(&package_root)?;
    if expected.len() != 64 || !expected.bytes().all(|byte|
        byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(fail("expected an independent lowercase SHA-256 image pin"));
    }
    if fs::metadata(path)?.len() > LIMIT { return Err(fail("application image size limit")); }
    let bytes = fs::read(path)?;
    if bytes.len() as u64 > LIMIT { return Err(fail("application image size limit")); }
    if rel::hash(&bytes) != expected { return Err(fail("application image hash differs from its pin")); }
    let text = std::str::from_utf8(&bytes)?;
    let image = rel::decode(text, KIND)?;
    let field_count = match string(&image, "format")? {
        FORMAT => 7,
        NATIVE_WEB_FORMAT => 8 + usize::from(image.get("browserStyles").is_some()),
        _ => return Err(fail("unsupported application image format")),
    };
    if image.as_object().is_none_or(|fields| fields.len() != field_count) {
        return Err(fail("unsupported application image format"));
    }
    if string(&image, "runtimeSha256")? != runtime_pin()? {
        return Err(fail("application image runtime pin differs from this executable"));
    }
    let declaration = string(&image, "declaration")?;
    let files = image["files"].as_object().ok_or_else(|| fail("missing application image files"))?;
    let mut used = BTreeSet::new();
    let app = Application::from_files(declaration, |path, extension, limit| {
        validate_path(path, extension)?;
        let entry = files.get(path).ok_or_else(|| fail(format!("missing image file {path}")))?;
        if entry.as_object().is_none_or(|fields| fields.len() != 2) {
            return Err(fail(format!("invalid image file record {path}")));
        }
        let text = string(entry, "text")?;
        if text.len() > limit { return Err(fail(format!("application file size limit at {path}"))); }
        if rel::hash(text) != string(entry, "sha256")? {
            return Err(fail(format!("application image file pin mismatch at {path}")));
        }
        used.insert(path.to_owned());
        Ok((PathBuf::from(path), text.to_owned()))
    })?;
    if used.len() != files.len() { return Err(fail("undeclared files in application image")); }
    if app.basis != string(&image, "basis")? { return Err(fail("application image basis differs from its sources")); }
    let prepared_styles = |entry: &str| -> Result<LoadedStyles> {
        let prepared = &image["browserStyles"];
        let text = string(prepared, "text")?;
        if prepared.as_object().is_none_or(|fields| fields.len() != 3)
            || string(prepared, "entry")? != entry || string(prepared, "sha256")? != rel::hash(text)
        {
            return Err(fail("prepared browser stylesheet differs from its declaration or pin"));
        }
        Ok(LoadedStyles::Prepared { entry:entry.to_owned(), text:text.to_owned() })
    };
    let browser_styles = match string(&image, "format")? {
        NATIVE_WEB_FORMAT if app.has_browser_abi() => {
            let startup = native_web_startup(&app)?;
            if image["startup"] != startup.contract {
                return Err(fail("native browser startup contract differs from its resolved profile"));
            }
            Some(match startup.phase {
                StylesPhase::Build => prepared_styles(&startup.entry)?,
                StylesPhase::Boot if image.get("browserStyles").is_none() => LoadedStyles::AtBoot(startup.entry),
                StylesPhase::Boot => return Err(fail("boot stylesheet must not carry a prepared body")),
            })
        }
        FORMAT if app.browser_styles_phase != Some(StylesPhase::Build) && image.get("browserStyles").is_none() => {
            app.has_browser_abi().then(|| LoadedStyles::AtBoot(app.browser_styles_entry().to_owned()))
        }
        _ => return Err(fail("application image stylesheet preparation differs from its declaration")),
    };
    let compiled = &image["programme"];
    if rel::hash(rel::encode(compiled, PROGRAMME_KIND)?) != string(&image, "programmeSha256")? {
        return Err(fail("compiled programme hash differs from its pin"));
    }
    let mut meter = Meter::new(20_000_000);
    let mut programme = app.load_compiled(compiled, &mut meter)?;
    if app.declared_grants().contains("reflection.image") {
        let inventory = files.iter().map(|(path, entry)| json!({"path":path,"sha256":entry["sha256"]})).collect::<Vec<_>>();
        programme.bind_image_reflection(json!({
            "sha256":expected, "runtimeSha256":image["runtimeSha256"], "programmeSha256":image["programmeSha256"],
            "basis":app.basis, "declaration":declaration, "files":inventory, "grants":app.declared_grants(),
            "operators":[]
        }), image["files"].clone());
    }
    Ok(LoadedImage { app, programme, meter, browser_styles })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Scratch(PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
    }

    #[test]
    fn prepared_web_images_and_the_public_legacy_format_keep_their_style_phases() -> Result<()> {
        let scratch = Scratch(std::env::temp_dir().join(format!("encounter-web-images-{}", nonce()?)));
        let root = &scratch.0;
        fs::create_dir(root)?;
        fs::write(root.join("page.encounter"), include_str!("../examples/web/page.encounter"))?;
        let declared = include_str!("../examples/web/application.rel");
        fs::write(root.join("application.rel"), declared)?;
        let current = root.join("current.rel");
        let pin = build(root, "application.rel", &current)?;
        match load(&current, &pin)?.browser_styles {
            Some(LoadedStyles::Prepared { entry, text }) => {
                assert_eq!(entry, "ui.styles");
                assert!(text.contains("system-ui"));
            }
            _ => panic!("expected prepared styles"),
        }

        let mut image = rel::decode(&fs::read_to_string(current)?, KIND)?;
        let fields = image.as_object_mut().unwrap();
        fields.remove("startup");
        fields.remove("browserStyles");
        fields.insert("format".to_owned(), json!(FORMAT));
        let text = rel::encode(&image, KIND)?;
        let path = root.join("legacy.rel");
        fs::write(&path, &text)?;
        assert!(matches!(load(&path, &rel::hash(&text))?.browser_styles,
            Some(LoadedStyles::AtBoot(entry)) if entry == "ui.styles"));
        Ok(())
    }
}
