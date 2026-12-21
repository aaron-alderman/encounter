// Loads the declarations shared by the original JS application hosts.
use crate::{
    Result, fail,
    process::{Meter, Programme, supports_port},
    rel::{self, Facts},
};
use serde_json::{Value, json};
use std::{collections::{BTreeMap, BTreeSet}, fs, path::{Component, Path, PathBuf}};

pub struct Application {
    pub state_profile: String,
    pub basis: String,
    sources: Vec<String>,
    catalogue: Value,
    entries: Vec<String>,
    browser_styles_entry: Option<String>,
    pub(crate) browser_styles_phase: Option<StylesPhase>,
    grants: BTreeSet<String>,
    datasets: BTreeMap<String, Dataset>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum StylesPhase {
    Build,
    Boot,
}

impl StylesPhase {
    pub(crate) fn parse(value: &str) -> Result<Self> {
        match value {
            "build" => Ok(Self::Build),
            "boot" => Ok(Self::Boot),
            _ => Err(fail("browserStylesPhase must be build or boot")),
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Build => "build",
            Self::Boot => "boot",
        }
    }
}

struct Dataset {
    format: String,
    digest: String,
    value: Value,
}

fn optional<'a>(facts: &'a Facts, subject: &str, key: &str) -> Result<Option<&'a str>> {
    match facts.values(subject, key).as_slice() {
        [] => Ok(None),
        [value] => Ok(Some(value)),
        _ => Err(fail(format!("expected at most one {subject}.{key}"))),
    }
}

pub(crate) fn validate_path(relative: &str, extension: &str) -> Result<()> {
    if Path::new(relative).is_absolute() {
        return Err(fail("application paths must be relative to the application root"));
    }
    let path = Path::new(relative);
    if relative.is_empty() || relative.contains('\\') || path.components().any(|part|
        !matches!(part, Component::Normal(_)))
    {
        return Err(fail("expected a portable application path"));
    }
    if path.extension().and_then(|value| value.to_str()) != Some(extension) {
        return Err(fail(format!("expected .{extension} file for {relative}")));
    }
    Ok(())
}

fn read_disk(root: &Path, relative: &str, extension: &str, limit: usize) -> Result<(PathBuf, String)> {
    validate_path(relative, extension)?;
    let path = root.join(relative).canonicalize()?;
    if !path.starts_with(root) || !path.is_file() || path.extension() != Path::new(relative).extension() {
        return Err(fail("declared path outside workspace"));
    }
    if fs::metadata(&path)?.len() > limit as u64 {
        return Err(fail(format!("application file size limit at {relative}")));
    }
    let text = fs::read_to_string(&path)?;
    if text.len() > limit { return Err(fail("application file size limit")); }
    Ok((path, text))
}

fn dataset(path: &str, text: &str, format: Option<&str>, pin: Option<&str>) -> Result<Dataset> {
    let digest = rel::hash(text);
    let format = format.unwrap_or("typed-rel");
    if (format == "rel-facts" && pin.is_none()) || pin.is_some_and(|pin| pin != digest) {
        return Err(fail(format!("application data hash differs from its pin at {path}")));
    }
    let value = match format {
        "rel-facts" => rel::relations(text)?,
        "typed-rel" => rel::application_data(text)?,
        _ => return Err(fail(format!("unsupported application data format {format}"))),
    };
    Ok(Dataset { format: format.to_owned(), digest, value })
}

pub(crate) fn browser_profile_port(name: &str) -> bool {
    (supports_port(name) || crate::browser_host::supports_port(name))
        && !matches!(name, "storage.snapshot" | "storage.operation" | "storage.cas" | "storage.history"
            | "attachment.verify" | "reflection.image" | "json.canonical")
}

#[derive(Clone, Copy)]
pub enum CheckProfile {
    Application,
    Browser,
    DurableBrowser,
    TempleBrowser,
}

impl CheckProfile {
    fn supports(self, name: &str) -> bool {
        match self {
            Self::Application => supports_port(name),
            Self::Browser => browser_profile_port(name),
            Self::DurableBrowser => browser_profile_port(name)
                || matches!(name, "storage.snapshot" | "storage.operation" | "storage.cas" | "storage.history"),
            Self::TempleBrowser => Self::DurableBrowser.supports(name) || crate::peer_host::supports_port(name),
        }
    }
}

impl Application {
    pub fn load(root: &Path, declaration: &str) -> Result<Self> {
        let root = root.canonicalize()?;
        Self::from_files(declaration, |path, extension, limit| read_disk(&root, path, extension, limit))
    }

    pub fn capture(root: &Path, declaration: &str) -> Result<(Self, BTreeMap<String, String>)> {
        let root = root.canonicalize()?;
        let mut files = BTreeMap::<String, (PathBuf, String)>::new();
        let application = Self::from_files(declaration, |path, extension, limit| {
            if let Some((resolved, text)) = files.get(path) {
                validate_path(path, extension)?;
                if text.len() > limit { return Err(fail("application file size limit")); }
                return Ok((resolved.clone(), text.clone()));
            }
            let file = read_disk(&root, path, extension, limit)?;
            files.insert(path.to_owned(), file.clone());
            Ok(file)
        })?;
        Ok((application, files.into_iter().map(|(name, (_, text))| (name, text)).collect()))
    }

    pub(crate) fn from_files(
        declaration: &str,
        mut read: impl FnMut(&str, &str, usize) -> Result<(PathBuf, String)>,
    ) -> Result<Self> {
        let (_, declaration) = read(declaration, "rel", 2_000_000)?;
        let facts = Facts::parse(&declaration)?;
        let app = "application";
        if optional(&facts, app, "contract")?.unwrap_or("encounter/application-declaration/1")
            != "encounter/application-declaration/1"
        {
            return Err(fail("unsupported application declaration contract"));
        }
        let state_profile = facts.one(app, "stateProfile")?.to_owned();
        let entries = facts.values(app, "entry");
        let browser_styles_entry = optional(&facts, app, "browserStylesEntry")?;
        if browser_styles_entry.is_some_and(|name| !entries.contains(&name)) {
            return Err(fail("browserStylesEntry must name a declared entry"));
        }
        let browser_styles_phase = optional(&facts, app, "browserStylesPhase")?
            .map(StylesPhase::parse).transpose()?;
        let modules = facts.values(app, "module");
        if state_profile.is_empty() || entries.is_empty() || modules.is_empty() {
            return Err(fail("application requires a state profile, modules, and entries"));
        }
        let mut paths = BTreeSet::new();
        let mut sources = Vec::new();
        let mut catalogue = Vec::new();
        for module in modules {
            let (path, source) = read(module, "encounter", 2_000_000)?;
            if !paths.insert(path) { return Err(fail("duplicate resolved application module")); }
            catalogue.push(json!({"path":module,"text":source}));
            sources.push(source);
        }
        let mut datasets = BTreeMap::new();
        let default = optional(&facts, app, "dataSource")?;
        let format = optional(&facts, app, "dataFormat")?;
        let pin = optional(&facts, app, "dataSha256")?;
        if let Some(path) = default {
            let (_, text) = read(path, "rel", 32_000_000)?;
            datasets.insert(String::new(), dataset(path, &text, format, pin)?);
        } else if format.is_some() || pin.is_some() {
            return Err(fail("default data format and pin require a data source"));
        }
        for name in facts.values(app, "dataset") {
            if !name.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
                || !name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                return Err(fail("invalid dataset name"));
            }
            let subject = format!("data.{name}");
            let path = facts.one(&subject, "source")?;
            let (_, text) = read(path, "rel", 32_000_000)?;
            let value = dataset(path, &text, optional(&facts, &subject, "format")?,
                optional(&facts, &subject, "sha256")?)?;
            datasets.insert(name.to_owned(), value);
        }
        for [subject, property, _] in &facts.0 {
            let valid = if subject == app {
                matches!(property.as_str(), "contract" | "stateProfile" | "entry" | "module" | "grant" |
                    "dataSource" | "dataFormat" | "dataSha256" | "dataset" | "browserStylesEntry" | "browserStylesPhase")
            } else {
                subject.strip_prefix("data.").is_some_and(|name| !name.is_empty() && datasets.contains_key(name))
                    && matches!(property.as_str(), "source" | "format" | "sha256")
            };
            if !valid { return Err(fail(format!("unsupported application declaration field {subject}.{property}"))); }
        }
        let grants: BTreeSet<String> = facts.values(app, "grant").into_iter().map(str::to_owned).collect();
        if grants.contains("source.catalogue") {
            let (_, manifest) = read("bootstrap/foundation.rel", "rel", 2_000_000)?;
            let manifest = Facts::parse(&manifest)?;
            for module in manifest.values("foundation", "module") {
                let (path, source) = read(module, "encounter", 2_000_000)?;
                if !paths.insert(path) { return Err(fail("duplicate resolved catalogue module")); }
                if rel::hash(&source) != manifest.one(module, "sha256")? {
                    return Err(fail(format!("source pin mismatch at {module}")));
                }
                catalogue.push(json!({"path":module,"text":source}));
            }
        }
        let mut identity = json!({
            "declaration":rel::hash(&declaration),"modules":sources.iter().map(rel::hash).collect::<Vec<_>>(),
            "datasets":datasets.iter().map(|(key, dataset)| (key, &dataset.digest)).collect::<BTreeMap<_,_>>()
        });
        if grants.contains("source.catalogue") {
            identity["catalogue"] = json!(catalogue.iter().skip(sources.len()).map(|module|
                (module["path"].as_str().unwrap_or_default(), rel::hash(module["text"].as_str().unwrap_or_default())))
                .collect::<Vec<_>>());
        }
        identity.sort_all_objects();
        let basis = rel::hash(serde_json::to_vec(&identity)?);
        Ok(Self {
            state_profile, basis, sources, catalogue:Value::Array(catalogue), entries: entries.into_iter().map(str::to_owned).collect(),
            grants, datasets, browser_styles_entry: browser_styles_entry.map(str::to_owned), browser_styles_phase,
        })
    }

    pub fn has_entry(&self, name: &str) -> bool {
        self.entries.iter().any(|entry| entry == name)
    }

    pub(crate) fn test_entries(&self) -> impl Iterator<Item = &str> {
        self.entries.iter().map(String::as_str).filter(|name| name.starts_with("test."))
    }

    pub fn admit_browser(&self, meter: &mut Meter) -> Result<Programme> {
        let mut programme = self.admit(meter)?;
        self.bind_browser(&mut programme)?;
        Ok(programme)
    }

    pub(crate) fn uses_native_startup(&self) -> bool {
        self.browser_styles_phase.is_some() || self.browser_styles_entry.is_some()
    }

    pub(crate) fn has_browser_abi(&self) -> bool {
        self.has_entry("app.newSession") && self.has_entry("app.request")
    }

    pub(crate) fn browser_styles_entry(&self) -> &str {
        self.browser_styles_entry.as_deref().unwrap_or_else(|| {
            if self.has_entry("ui.presentationStyles") { "ui.presentationStyles" } else { "ui.styles" }
        })
    }

    pub(crate) fn resolved_browser_styles_entry(&self) -> Result<&str> {
        if let Some(entry) = &self.browser_styles_entry {
            return Ok(entry);
        }
        match (self.has_entry("ui.styles"), self.has_entry("ui.presentationStyles")) {
            (true, false) => Ok("ui.styles"),
            (false, true) => Ok("ui.presentationStyles"),
            _ => Err(fail("native browser application requires browserStylesEntry or exactly one standard stylesheet entry")),
        }
    }

    pub(crate) fn render_browser_styles(&self, programme: &Programme, entry: &str, meter: &mut Meter) -> Result<String> {
        programme.run(entry, Value::Null, meter)?
            .as_str().map(str::to_owned).ok_or_else(|| fail("expected stylesheet text"))
    }

    pub(crate) fn bind_browser_entry(&self, programme: &mut Programme, entry: &str) -> Result<()> {
        if !self.has_browser_abi() || !self.has_entry(entry) {
            return Err(fail("expected the browser application entry points"));
        }
        self.bind_data(programme);
        Ok(())
    }

    pub(crate) fn bind_browser(&self, programme: &mut Programme) -> Result<()> {
        self.bind_browser_entry(programme, self.browser_styles_entry())
    }

    pub(crate) fn declared_entries(&self) -> &[String] { &self.entries }

    pub(crate) fn declared_grants(&self) -> &BTreeSet<String> { &self.grants }

    pub(crate) fn bind_data(&self, programme: &mut Programme) {
        if self.grants.contains("source.catalogue") {
            programme.bind_catalogue(self.catalogue.clone());
        }
        for (name, dataset) in &self.datasets {
            programme.bind_dataset(name.clone(), dataset.value.clone());
        }
    }

    pub(crate) fn load_compiled(&self, compiled: &Value, meter: &mut Meter) -> Result<Programme> {
        let grants = self.checked_grants()?;
        let entries = self.entries.iter().map(String::as_str).collect::<Vec<_>>();
        Programme::from_compiled(compiled, &entries, &grants, self.sources.iter().map(String::len).sum(), meter)
    }

    fn checked_grants(&self) -> Result<BTreeSet<&str>> {
        let grants = self.grants.iter().map(String::as_str).collect::<BTreeSet<_>>();
        if let Some(port) = grants.iter().find(|name| !supports_port(name)) {
            return Err(fail(format!("unsupported declared grant: {port}")));
        }
        Ok(grants)
    }

    pub fn admit_native_browser(&self, meter: &mut Meter, profile: CheckProfile) -> Result<Programme> {
        if !self.has_entry("browser.boot") {
            return Err(fail("expected a declared browser.boot entry"));
        }
        let grants = self.grants.iter().map(String::as_str).collect::<BTreeSet<_>>();
        if matches!(profile, CheckProfile::TempleBrowser) && !self.has_entry("peer.receive") {
            return Err(fail("expected a declared peer.receive entry"));
        }
        if let Some(port) = grants.iter().find(|name| !profile.supports(name)) {
            return Err(fail(format!("unsupported declared browser grant: {port}")));
        }
        let entries = self.entries.iter().map(String::as_str).collect::<Vec<_>>();
        let mut programme = Programme::admit_entries(&self.sources, &entries, &grants, meter)?;
        if matches!(profile, CheckProfile::TempleBrowser) && self.has_entry(crate::peer_host::RETRY_ENTRY) {
            crate::peer_host::require_retry_grants(&programme)?;
        }
        self.bind_data(&mut programme);
        Ok(programme)
    }

    pub fn admit(&self, meter: &mut Meter) -> Result<Programme> {
        let grants = self.checked_grants()?;
        let entries = self.entries.iter().map(String::as_str).collect::<Vec<_>>();
        Programme::admit_entries(&self.sources, &entries, &grants, meter)
    }

    pub fn check(&self, profile: CheckProfile) -> Result<bool> {
        let native_browser = !matches!(profile, CheckProfile::Application);
        let grants = self.grants.iter().map(String::as_str).collect::<BTreeSet<_>>();
        let supported = |name| profile.supports(name);
        let missing = grants.iter().copied().filter(|name| !supported(*name)).collect::<Vec<_>>();
        let restricted = grants.iter().filter_map(|name| {
            let limit = match *name {
                "source.observe" | "encounter.execute" => "one pure scalar expression with entry run",
                "text.matches" | "text.match" | "text.matchAll" | "text.replace" | "text.split" => "bounded regular-expression profile",
                "kernel.execute" if native_browser => "session ticket from kernel.prepare; raw or prelowered models are refused",
                _ => return None,
            };
            Some(json!({"port":name,"limit":limit}))
        }).collect::<Vec<_>>();
        let native_grants = grants.iter().copied().filter(|port| supported(*port)).collect();
        let entries = self.entries.iter().map(|entry| {
            let error = Programme::admit(&self.sources, entry, &native_grants, &mut Meter::new(20_000_000))
                .and_then(|programme| {
                    if matches!(profile, CheckProfile::TempleBrowser) && entry == crate::peer_host::RETRY_ENTRY {
                        crate::peer_host::require_retry_grants(&programme)?;
                    }
                    Ok(())
                }).err().map(|error| error.to_string());
            json!({"entry":entry,"admitted":error.is_none(),"blocker":error})
        }).collect::<Vec<_>>();
        let missing_boot = native_browser && !self.has_entry("browser.boot");
        let missing_peer = matches!(profile, CheckProfile::TempleBrowser) && !self.has_entry("peer.receive");
        let admitted = !missing_boot && !missing_peer && missing.is_empty() && entries.iter().all(|entry| entry["admitted"] == true);
        let syntax = Programme::syntax_inventory(&self.sources)?;
        println!("{}", serde_json::to_string_pretty(&json!({
            "stateProfile":self.state_profile,"modules":self.sources.len(),
            "datasets":self.datasets.iter().map(|(name, data)|
                json!({"name":name,"format":data.format,"sha256":data.digest})).collect::<Vec<_>>(),
            "entries":entries,"unboundGrants":missing,"limitedGrants":restricted,
            "missingBrowserBoot":missing_boot,"missingPeerReceive":missing_peer,"moduleSyntaxInventory":syntax,"admitted":admitted
        }))?);
        Ok(admitted)
    }
}
