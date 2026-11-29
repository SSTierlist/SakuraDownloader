#[derive(Clone, Copy, PartialEq)]
pub enum Src {
    #[allow(dead_code)]
    GhTag(&'static str, &'static str),

    GhLatest(&'static str),

    GhRepo(&'static str),

    #[allow(dead_code)]
    GhDir(&'static str, &'static str),

    #[allow(dead_code)]
    Raw(&'static str),

    Direct(&'static str),

    Web(&'static str),

    Bundled(&'static str, &'static str),

    Soon,
}

impl Src {
    pub fn page(&self) -> Option<String> {
        Some(match self {
            Src::GhTag(r, t) => format!("https://github.com/{r}/releases/tag/{t}"),
            Src::GhLatest(r) => format!("https://github.com/{r}/releases"),
            Src::GhRepo(r) | Src::GhDir(r, _) => format!("https://github.com/{r}"),
            Src::Raw(u) => u
                .replace("raw.githubusercontent.com", "github.com")
                .replacen("/main/", "/blob/main/", 1),
            Src::Direct(u) | Src::Web(u) => u.to_string(),
            Src::Bundled(..) | Src::Soon => return None,
        })
    }

    pub fn badge(&self) -> &'static str {
        match self {
            Src::GhTag(..) => "release",
            Src::GhLatest(_) => "latest",
            Src::GhRepo(_) => "source",
            Src::GhDir(..) => "scripts",
            Src::Raw(_) => "script",
            Src::Direct(_) => "direct",
            Src::Web(_) => "web",
            Src::Bundled(..) => "bundled",
            Src::Soon => "soon",
        }
    }

    pub fn downloadable(&self) -> bool {
        !matches!(self, Src::Web(_) | Src::Soon)
    }
}

pub struct Tool {
    pub name: &'static str,
    pub desc: &'static str,
    pub src: Src,
}

pub struct Cat {
    pub name: &'static str,
    pub rgb: (u8, u8, u8),
    pub blurb: &'static str,

    pub folder: &'static str,
    pub tools: &'static [Tool],
}

const fn t(name: &'static str, desc: &'static str, src: Src) -> Tool {
    Tool { name, desc, src }
}

pub const MOD_ANALYZER: &str = include_str!("../assets/MeowModAnalyzer.ps1");

const T01: &[Tool] = &[
            t("MeowImportsChecker", "Checks imports of suspicious binaries",
              Src::GhLatest("MeowTonynoh/MeowImportsChecker")),
            t("MeowClientFucker", "Cheat client detection and teardown",
              Src::GhLatest("MeowTonynoh/MeowClientFucker")),
            t("MeowResolver", "Resolves and cross-checks artefacts",
              Src::GhLatest("MeowTonynoh/MeowResolver")),
            t("MeowModAnalyzer", "Minecraft mod jar analyzer (PowerShell)",
              Src::Bundled("MeowModAnalyzer.ps1", MOD_ANALYZER)),
            t("JVM Forensics", "JVM-level forensic analysis", Src::Soon),
            t("MeowCommandFinder", "Recovers executed command lines", Src::Soon),
];

const T02: &[Tool] = &[
            t("PrefetchView++", "Parses prefetch, extracting file info",
              Src::GhLatest("Orbdiff/PrefetchView")),
            t("BAMReveal", "Parses the BAM forensic artefact",
              Src::GhLatest("Orbdiff/BAMReveal")),
            t("StringsParser", "Strings + YARA + signature scanner",
              Src::GhLatest("Orbdiff/StringsParser")),
            t("AmcacheParser", "Parses AmCache with YARA + signatures",
              Src::GhLatest("Orbdiff/AmcacheParser")),
            t("JournalParser", "Parses NTFS USN Journal entries",
              Src::GhLatest("Orbdiff/JournalParser")),
            t("CheckDeletedUSN", "Compares USN timestamps vs boot time",
              Src::GhLatest("Orbdiff/CheckDeletedUSN")),
            t("Fileless", "Detects fileless execution via eventlog + memdump",
              Src::GhLatest("Orbdiff/Fileless")),
            t("JARParser", "Parses JAR prefetch, DcomLaunch strings, etc",
              Src::GhLatest("Orbdiff/JARParser")),
            t("PFTrace", "Rundll32 / Regsvr32 prefetch analysis",
              Src::GhLatest("Orbdiff/PFTrace")),
            t("InjGen", "Detects JNI / JVMTI memory injections",
              Src::GhLatest("Orbdiff/InjGen")),
            t("Hardlink Detector", "MFT hardlink detection",
              Src::GhLatest("Orbdiff/MFT-HardLink")),
            t("UserAssistView", "Parses the UserAssist artefact",
              Src::GhLatest("Orbdiff/UserAssistView")),
];

const T03: &[Tool] = &[
            t("JournalTrace", "USN Journal tracing",
              Src::GhLatest("spokwn/JournalTrace")),
            t("ReplaceParser", "Parses replace-mod artefacts",
              Src::GhLatest("spokwn/Replaceparser")),
            t("BAMParser", "Background Activity Moderator parser",
              Src::GhLatest("spokwn/BAM-parser")),
            t("BAMDeletedKeys", "Finds deleted BAM registry keys",
              Src::GhLatest("spokwn/BamDeletedKeys")),
            t("ProcessParser", "Running process analysis",
              Src::GhLatest("spokwn/process-parser")),
            t("Espouken Tool", "All-in-one screenshare toolkit",
              Src::GhLatest("spokwn/Tool")),
            t("KernelDumpTool", "Kernel live dump creation",
              Src::GhLatest("spokwn/KernelLiveDumpTool")),
            t("PcaSvcExecuted", "PcaSvc executed-program artefacts",
              Src::GhLatest("spokwn/pcasvc-executed")),
            t("PathsParser", "Parses recorded executable paths",
              Src::GhLatest("spokwn/PathsParser")),
];

const T04: &[Tool] = &[
            t("StegDetect", "Steganography detection",
              Src::GhLatest("Inkenal/StegDetect")),
            t("RegistryScanner", "Registry artefact scanner",
              Src::GhLatest("Inkenal/RegistryScanner")),
            t("TaskParser", "Scheduled task parser",
              Src::GhLatest("Inkenal/TaskParser")),
];

const T05: &[Tool] = &[
            t("Collector++", "Full artefact collector", Src::Web("https://detect.ac/tool/Collector++")),
            t("KernelLiveDump++", "Kernel live dump utility", Src::Web("https://detect.ac/tool/KernelLiveDump++")),
            t("JournalTrace++", "USN journal tracing", Src::Web("https://detect.ac/tool/JournalTrace++")),
            t("StringExplorer++", "String explorer", Src::Web("https://detect.ac/tool/StringExplorer++")),
            t("MFTExplorer++", "MFT explorer", Src::Web("https://detect.ac/tool/MFTExplorer++")),
            t("AmcacheParser++", "AmCache parser", Src::Web("https://detect.ac/tool/AmcacheParser++")),
            t("BamParser++", "BAM parser", Src::Web("https://detect.ac/tool/BamParser++")),
            t("BrowserDownloadsView++", "Browser download history", Src::Web("https://detect.ac/tool/BrowserDownloadsView++")),
            t("WinPrefetchView++", "Prefetch viewer", Src::Web("https://detect.ac/tool/WinPrefetchView++")),
            t("Autoruns++", "Autostart entry viewer", Src::Web("https://detect.ac/tool/Autoruns++")),
            t("USBDeview++", "USB device history", Src::Web("https://detect.ac/tool/USBDeview++")),
            t("SavedFilesViewer++", "Saved files viewer", Src::Web("https://detect.ac/tool/SavedFilesViewer++")),
            t("PathsParser++", "Paths parser", Src::Web("https://detect.ac/tool/PathsParser++")),
            t("SRUMExplorer++", "SRUM explorer", Src::Web("https://detect.ac/tool/SRUMExplorer++")),
];

const T06: &[Tool] = &[];

const T07: &[Tool] = &[
            t("FullEventLogView", "Windows event log viewer", Src::Direct("https://www.nirsoft.net/utils/fulleventlogview-x64.zip")),
            t("PreviousFilesRecovery", "Recovers previous file versions", Src::Direct("https://www.nirsoft.net/utils/previousfilesrecovery.zip")),
            t("NetworkUsageView", "Per-app network usage history", Src::Direct("https://www.nirsoft.net/utils/networkusageview-x64.zip")),
            t("BrowserDownloadsView", "Browser download history", Src::Direct("https://www.nirsoft.net/utils/browserdownloadsview-x64.zip")),
            t("AlternateStreamView", "NTFS alternate data streams", Src::Direct("https://www.nirsoft.net/utils/alternatestreamview-x64.zip")),
            t("USBDeview", "USB device history", Src::Direct("https://www.nirsoft.net/utils/usbdeview-x64.zip")),
            t("OpenSaveFilesView", "Open/Save dialog history", Src::Direct("https://www.nirsoft.net/utils/opensavefilesview-x64.zip")),
            t("ExecutedProgramsList", "Previously executed programs", Src::Direct("https://www.nirsoft.net/utils/executedprogramslist.zip")),
            t("TaskSchedulerView", "Scheduled task viewer", Src::Direct("https://www.nirsoft.net/utils/taskschedulerview-x64.zip")),
            t("JumpListsView", "Jump list viewer", Src::Direct("https://www.nirsoft.net/utils/jumplistsview.zip")),
            t("WinPrefetchView", "Prefetch viewer", Src::Direct("https://www.nirsoft.net/utils/winprefetchview-x64.zip")),
            t("RegScanner", "Registry search tool", Src::Direct("https://www.nirsoft.net/utils/regscanner-x64.zip")),
            t("ShellBagsView", "ShellBags viewer", Src::Direct("https://www.nirsoft.net/utils/shellbagsview-x64.zip")),
];

const T08: &[Tool] = &[
            t("AmcacheParser", "AmCache parser", Src::Direct("https://download.ericzimmermanstools.com/AmcacheParser.zip")),
            t("AppCompatCacheParser", "Shimcache parser", Src::Direct("https://download.ericzimmermanstools.com/AppCompatCacheParser.zip")),
            t("bstrings", "Strings extraction", Src::Direct("https://download.ericzimmermanstools.com/bstrings.zip")),
            t("JumpListExplorer", "Jump list GUI explorer", Src::Direct("https://download.ericzimmermanstools.com/net/JumpListExplorer.zip")),
            t("MFTECmd", "MFT / USN / Boot parser", Src::Direct("https://download.ericzimmermanstools.com/MFTECmd.zip")),
            t("PECmd", "Prefetch parser", Src::Direct("https://download.ericzimmermanstools.com/PECmd.zip")),
            t("RBCmd", "Recycle bin parser", Src::Direct("https://download.ericzimmermanstools.com/RBCmd.zip")),
            t("RecentFileCacheParser", "RecentFileCache parser", Src::Direct("https://download.ericzimmermanstools.com/RecentFileCacheParser.zip")),
            t("RECmd", "Registry command line parser", Src::Direct("https://download.ericzimmermanstools.com/RECmd.zip")),
            t("RegistryExplorer", "Registry GUI explorer", Src::Direct("https://download.ericzimmermanstools.com/net/RegistryExplorer.zip")),
            t("ShellBagsExplorer", "ShellBags GUI explorer", Src::Direct("https://download.ericzimmermanstools.com/net/ShellBagsExplorer.zip")),
            t("SrumECmd", "SRUM parser", Src::Direct("https://download.ericzimmermanstools.com/SrumECmd.zip")),
            t("TimelineExplorer", "CSV timeline viewer", Src::Direct("https://download.ericzimmermanstools.com/net/TimelineExplorer.zip")),
];

const T09: &[Tool] = &[
            t("Strings", "Scans files for unicode/ascii strings", Src::Direct("https://download.sysinternals.com/files/Strings.zip")),
            t("Process Explorer", "Advanced task manager", Src::Direct("https://download.sysinternals.com/files/ProcessExplorer.zip")),
            t("Autoruns", "Autostart entry manager", Src::Direct("https://download.sysinternals.com/files/Autoruns.zip")),
            t("Process Monitor", "Live file/registry/process monitor", Src::Direct("https://download.sysinternals.com/files/ProcessMonitor.zip")),
            t("TCPView", "Live TCP/UDP endpoint viewer", Src::Direct("https://download.sysinternals.com/files/TCPView.zip")),
            t("WinPmem", "Physical memory acquisition",
              Src::GhLatest("Velocidex/WinPmem")),
];

const T10: &[Tool] = &[
            t("System Informer", "Process explorer successor (canary)",
              Src::GhLatest("winsiderss/si-builds")),
            t("Everything", "Instant file name search",
              Src::Direct("https://www.voidtools.com/Everything-1.5.0.1424b.x64-Setup.exe")),
            t("FTK Imager", "Forensic disk imaging",
              Src::Direct("https://aesthetic-dango-468931.netlify.app/ftkimager.exe")),
            t("jd-gui", "Java decompiler GUI", Src::GhLatest("java-decompiler/jd-gui")),
            t("Recaf", "Java bytecode editor",
              Src::GhLatest("Col-E/Recaf")),
            t("Velociraptor", "Endpoint visibility and collection",
              Src::GhLatest("Velocidex/velociraptor")),
            t("Magnet RAM Capture", "Memory acquisition by Magnet Forensics",
              Src::Web("https://www.magnetforensics.com/resources/magnet-ram-capture/")),
            t("DumpIt", "One-click memory dump",
              Src::Web("https://www.mediafire.com/file/dfuu14vldnoiy42/DumpIt.exe/file")),
            t("Mars Dump Analyzer", "Pixel dump analysis",
              Src::GhLatest("zedoonvm1/MarsPixelDumpAnalyzer")),
            t("Jarabel", "JAR inspection utility", Src::GhLatest("nay-cat/Jarabel")),
            t("Detect It Easy", "File type and packer identification",
              Src::GhLatest("horsicq/DIE-engine")),
            t("Hayabusa", "Windows event log threat hunting",
              Src::GhLatest("Yamato-Security/hayabusa")),
            t("Hollows Hunter", "Scans processes for implants",
              Src::GhLatest("hasherezade/hollows_hunter")),
            t("HxD", "Hex editor and disk editor",
              Src::Direct("https://mh-nexus.de/downloads/HxDSetup.zip")),
            t("Disk Drill", "Data recovery",
              Src::Web("https://www.cleverfiles.com/data-recovery-software.html")),
];

const T11: &[Tool] = &[
            t("VirusTotal", "Multi-engine file and URL scanner", Src::Web("https://virustotal.com/")),
            t("JarScanner", "Minecraft jar cheat scanner", Src::Web("https://jarscanner.org/")),
            t("MetaDefender", "Multi-engine scanner by OPSWAT", Src::Web("https://metadefender.com/")),
            t("VirScan", "Multi-engine file scanner", Src::Web("https://www.virscan.org/")),
            t("filescan.io", "Static malware analysis sandbox", Src::Web("https://www.filescan.io/")),
            t("Hybrid Analysis", "Sandbox by CrowdStrike", Src::Web("https://hybrid-analysis.com/")),
];

const T12: &[Tool] = &[
            t("MeowTonynoh", "Author page", Src::Web("https://github.com/MeowTonynoh")),
            t("Tonynoh-PS1", "MeowTonynoh's script repo", Src::Web("https://github.com/MeowTonynoh/Tonynoh-PS1")),
            t("Orbdiff", "Author page", Src::Web("https://github.com/Orbdiff")),
            t("spokwn", "Author page", Src::Web("https://github.com/spokwn")),
            t("Inkenal (Vigil)", "Author page", Src::Web("https://github.com/Inkenal")),
            t("detect.ac", "Tool index", Src::Web("https://detect.ac/")),
            t("lilith-ps", "praiselily's script repo", Src::Web("https://github.com/praiselily/lilith-ps")),
            t("AguaConGas17 Powershells", "Script repo", Src::Web("https://github.com/AguaConGas17/Powershells")),
            t("zedoonvm1 scripts", "Script repo", Src::Web("https://github.com/zedoonvm1/powershell-scripts")),
            t("NirSoft", "Utility index", Src::Web("https://www.nirsoft.net/utils/index.html")),
            t("Eric Zimmerman Tools", "Tool index", Src::Web("https://ericzimmermanstools.com/")),
            t("Sysinternals", "Microsoft Sysinternals", Src::Web("https://learn.microsoft.com/sysinternals/")),
            t("System Informer", "Project page", Src::Web("https://systeminformer.sourceforge.io/")),
            t("voidtools Everything", "Project page", Src::Web("https://www.voidtools.com/")),
            t("Velociraptor", "Documentation", Src::Web("https://docs.velociraptor.app/")),
            t("Recaf", "Project page", Src::Web("https://github.com/Col-E/Recaf")),
            t("jd-gui", "Project page", Src::Web("https://github.com/java-decompiler/jd-gui")),
            t("Detect It Easy", "Project page", Src::Web("https://github.com/horsicq/detect-it-easy")),
            t("Hayabusa", "Project page", Src::Web("https://github.com/Yamato-Security/hayabusa")),
            t("Hollows Hunter", "Project page", Src::Web("https://github.com/hasherezade/hollows_hunter")),
            t("HxD", "Project page", Src::Web("https://mh-nexus.de/en/hxd/")),
            t("WinPmem", "Project page", Src::Web("https://github.com/Velocidex/WinPmem")),
            t("ascii-art bloom", "Intro animation, by @edjonesv (MIT)",
              Src::Web("https://github.com/edwardjones7/ascii-art")),
];

pub fn categories() -> Vec<Cat> {
    vec![
        Cat {
            name: "MeowTonynoh",
            rgb: (255, 158, 192),
            blurb: "Tools by MeowTonynoh — github.com/MeowTonynoh",
            folder: "MeowTonynoh",
            tools: T01,
        },
        Cat {
            name: "OrbDiff",
            rgb: (255, 190, 214),
            blurb: "Tools developed by Orbdiff — github.com/Orbdiff",
            folder: "OrbDiff",
            tools: T02,
        },
        Cat {
            name: "Spokwn",
            rgb: (255, 140, 170),
            blurb: "Tools by spokwn — github.com/spokwn",
            folder: "Spokwn",
            tools: T03,
        },
        Cat {
            name: "Vigil",
            rgb: (232, 98, 149),
            blurb: "Tools by Inkenal — github.com/Inkenal",
            folder: "Vigil",
            tools: T04,
        },
        Cat {
            name: "Detect.ac",
            rgb: (190, 150, 255),
            blurb: "detect.ac tool pages — open to grab the newest build",
            folder: "Detect.ac",
            tools: T05,
        },
        Cat {
            name: "Scripts",
            rgb: (255, 206, 133),
            blurb: "Every script from the four repos — click one to run it straight from GitHub",
            folder: "Scripts",
            tools: T06,
        },
        Cat {
            name: "NirSoft",
            rgb: (143, 224, 176),
            blurb: "NirSoft utilities — nirsoft.net/utils",
            folder: "NirSoft",
            tools: T07,
        },
        Cat {
            name: "Eric Zimmerman",
            rgb: (255, 122, 122),
            blurb: "Eric Zimmerman's tools — extracted to <root>\\Zimmerman",
            folder: "Zimmerman",
            tools: T08,
        },
        Cat {
            name: "Sysinternals",
            rgb: (150, 190, 255),
            blurb: "Sysinternals suite + memory acquisition",
            folder: "Sysinternals",
            tools: T09,
        },
        Cat {
            name: "Others",
            rgb: (190, 255, 220),
            blurb: "Everything else worth having on the stick",
            folder: "Others",
            tools: T10,
        },
        Cat {
            name: "Webs",
            rgb: (130, 210, 255),
            blurb: "Online scanners — click to open in your browser",
            folder: "",
            tools: T11,
        },
        Cat {
            name: "Sourced",
            rgb: (255, 226, 240),
            blurb: "Where every tool in this app comes from",
            folder: "",
            tools: T12,
        },
    ]
}
