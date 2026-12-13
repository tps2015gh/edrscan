package main

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// Raw data produced by scripts/collect.ps1 (read-only collector)
// ---------------------------------------------------------------------------

type RawData struct {
	Meta           Meta              `json:"meta"`
	System         SystemInfo        `json:"system"`
	Defender       *DefenderStatus   `json:"defender"`
	DefenderPrefs  *DefenderPrefs    `json:"defenderPrefs"`
	DefenderReg    map[string]string `json:"defenderRegistry"`
	SecurityCenter []WSCProduct      `json:"securityCenter"`
	Services       []ServiceInfo     `json:"services"`
	Drivers        []DriverInfo      `json:"drivers"`
	Processes      []ProcessInfo     `json:"processes"`
	Software       []SoftwareInfo    `json:"software"`
	Hotfixes       []HotfixInfo      `json:"hotfixes"`
	PendingReboot  PendingReboot     `json:"pendingReboot"`
}

type Meta struct {
	ScriptVersion string   `json:"scriptVersion"`
	CollectedAt   string   `json:"collectedAt"`
	Hostname      string   `json:"hostname"`
	User          string   `json:"user"`
	Elevated      bool     `json:"elevated"`
	PSVersion     string   `json:"psVersion"`
	PSEdition     string   `json:"psEdition"`
	Errors        []string `json:"errors"`
}

type SystemInfo struct {
	ComputerName   string `json:"computerName"`
	UserName       string `json:"userName"`
	Domain         string `json:"domain"`
	OSCaption      string `json:"osCaption"`
	OSVersion      string `json:"osVersion"`
	Build          string `json:"build"`
	UBR            string `json:"ubr"`
	DisplayVersion string `json:"displayVersion"`
	ReleaseID      string `json:"releaseId"`
	EditionID      string `json:"editionId"`
	ProductName    string `json:"productName"`
	InstallType    string `json:"installType"`
	ProductType    int    `json:"productType"`
	OSArchitecture string `json:"osArchitecture"`
	InstallDate    string `json:"installDate"`
	LastBoot       string `json:"lastBoot"`
	Manufacturer   string `json:"manufacturer"`
	Model          string `json:"model"`
	BIOSVersion    string `json:"biosVersion"`
	TotalRAMBytes  int64  `json:"totalRamBytes"`
	Processors     int    `json:"processors"`
	Locale         string `json:"locale"`
	TimeZone       string `json:"timeZone"`
}

type DefenderStatus struct {
	Available                       bool   `json:"available"`
	AMServiceEnabled                bool   `json:"amServiceEnabled"`
	AntivirusEnabled                bool   `json:"antivirusEnabled"`
	AntispywareEnabled              bool   `json:"antispywareEnabled"`
	BehaviorMonitorEnabled          bool   `json:"behaviorMonitorEnabled"`
	IoavProtectionEnabled           bool   `json:"ioavProtectionEnabled"`
	OnAccessProtectionEnabled       bool   `json:"onAccessProtectionEnabled"`
	RealTimeProtectionEnabled       bool   `json:"realTimeProtectionEnabled"`
	NISEnabled                      bool   `json:"nisEnabled"`
	IsTamperProtected               bool   `json:"isTamperProtected"`
	TamperProtectionSource          string `json:"tamperProtectionSource"`
	AMRunningMode                   string `json:"amRunningMode"`
	AMProductVersion                string `json:"amProductVersion"`
	AMEngineVersion                 string `json:"amEngineVersion"`
	AntivirusSignatureVersion       string `json:"antivirusSignatureVersion"`
	AntivirusSignatureLastUpdated   string `json:"antivirusSignatureLastUpdated"`
	AntispywareSignatureVersion     string `json:"antispywareSignatureVersion"`
	AntispywareSignatureLastUpdated string `json:"antispywareSignatureLastUpdated"`
	DefenderSignaturesOutOfDate     bool   `json:"defenderSignaturesOutOfDate"`
	QuickScanAge                    int64  `json:"quickScanAge"`
	FullScanAge                     int64  `json:"fullScanAge"`
	ComputerState                   int64  `json:"computerState"`
}

type DefenderPrefs struct {
	Available                    bool `json:"available"`
	ExclusionPathCount           int  `json:"exclusionPathCount"`
	ExclusionExtensionCount      int  `json:"exclusionExtensionCount"`
	ExclusionProcessCount        int  `json:"exclusionProcessCount"`
	ExclusionIPCount             int  `json:"exclusionIpCount"`
	DisableRealtimeMonitoring    bool `json:"disableRealtimeMonitoring"`
	DisableBehaviorMonitoring    bool `json:"disableBehaviorMonitoring"`
	DisableIOAVProtection        bool `json:"disableIOAVProtection"`
	PUAProtection                int  `json:"puaProtection"`
	EnableControlledFolderAccess int  `json:"enableControlledFolderAccess"`
	MAPSReporting                int  `json:"mapsReporting"`
	SubmitSamplesConsent         int  `json:"submitSamplesConsent"`
}

type WSCProduct struct {
	Class                    string `json:"class"`
	DisplayName              string `json:"displayName"`
	ProductState             int64  `json:"productState"`
	InstanceGUID             string `json:"instanceGuid"`
	PathToSignedProductExe   string `json:"pathToSignedProductExe"`
	PathToSignedReportingExe string `json:"pathToSignedReportingExe"`
	Timestamp                string `json:"timestamp"`
}

type ServiceInfo struct {
	Name        string `json:"name"`
	DisplayName string `json:"displayName"`
	State       string `json:"state"`
	StartMode   string `json:"startMode"`
	PathName    string `json:"pathName"`
	ProcessID   int    `json:"processId"`
}

type DriverInfo struct {
	Name        string `json:"name"`
	DisplayName string `json:"displayName"`
	State       string `json:"state"`
	StartMode   string `json:"startMode"`
	PathName    string `json:"pathName"`
}

type ProcessInfo struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
	Path string `json:"path"`
}

type SoftwareInfo struct {
	Name            string `json:"name"`
	Version         string `json:"version"`
	Publisher       string `json:"publisher"`
	InstallDate     string `json:"installDate"`
	InstallLocation string `json:"installLocation"`
}

type HotfixInfo struct {
	ID          string `json:"id"`
	Description string `json:"description"`
	InstalledOn string `json:"installedOn"`
	InstalledBy string `json:"installedBy"`
}

type PendingReboot struct {
	CBSRebootPending  bool `json:"cbsRebootPending"`
	WURebootRequired  bool `json:"wuRebootRequired"`
	PendingFileRename bool `json:"pendingFileRename"`
}

func (p PendingReboot) Any() bool {
	return p.CBSRebootPending || p.WURebootRequired || p.PendingFileRename
}

func (p PendingReboot) Reasons() []string {
	var out []string
	if p.CBSRebootPending {
		out = append(out, "Component Based Servicing ต้องการรีบูต")
	}
	if p.WURebootRequired {
		out = append(out, "Windows Update ต้องการรีบูต")
	}
	if p.PendingFileRename {
		out = append(out, "มีไฟล์รอเปลี่ยนชื่อ/ลบหลังรีบูต (PendingFileRenameOperations)")
	}
	return out
}

// ---------------------------------------------------------------------------
// Normalised product model
// ---------------------------------------------------------------------------

type Product struct {
	Key        string
	Name       string
	Vendor     string
	Types      []string
	Status     string
	Detail     string
	Version    string
	Signature  string
	SigClass   string
	Registered bool
	WSCState   string
	Evidence   []string
	Notes      []string
	Services   []string
	Drivers    []string
	Processes  []string
	Software   []string
	Paths      []string
}

func (p *Product) HasType(t string) bool {
	for _, x := range p.Types {
		if x == t {
			return true
		}
	}
	return false
}

func (p *Product) Active() bool {
	return p.Status == "Active" || p.Status == "Running"
}

func (p *Product) AddType(t string) {
	if !p.HasType(t) {
		p.Types = append(p.Types, t)
	}
}

func addUnique(list []string, value string) []string {
	for _, v := range list {
		if v == value {
			return list
		}
	}
	return append(list, value)
}

func normalizeName(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimSuffix(s, ".exe")
	s = strings.TrimSuffix(s, ".sys")
	return s
}

// matchAny matches a candidate name against patterns. Very short patterns
// (<= 5 chars) must match exactly to avoid false positives such as "avg"
// matching random words.
func matchAny(candidate string, patterns []string) bool {
	c := normalizeName(candidate)
	if c == "" {
		return false
	}
	for _, raw := range patterns {
		p := normalizeName(raw)
		if p == "" {
			continue
		}
		if len([]rune(p)) <= 5 {
			if c == p {
				return true
			}
			continue
		}
		if strings.Contains(c, p) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Vendor signature database
// ---------------------------------------------------------------------------

type vendorDef struct {
	Key      string
	Name     string
	Types    []string
	Names    []string
	Services []string
	Procs    []string
	Drivers  []string
}

var vendorDefs = []vendorDef{
	{
		Key: "microsoft-defender", Name: "Microsoft Defender", Types: []string{"AV"},
		Names:    []string{"windows defender", "microsoft defender", "defender antivirus", "defender for endpoint", "microsoft defender xdr", "security essentials", "microsoft security client"},
		Services: []string{"windefend", "sense", "wdnisvc", "mssense"},
		Procs:    []string{"msmpeng", "mssense", "senseir", "nissrv"},
		Drivers:  []string{"wdfilter", "wdboot", "wdnisdrv", "mssecflt", "mpsdrv"},
	},
	{
		Key: "crowdstrike", Name: "CrowdStrike Falcon", Types: []string{"EDR", "XDR"},
		Names:    []string{"crowdstrike", "falcon sensor", "falcon insight", "falcon edr", "falcon xdr", "crowdstrike falcon"},
		Services: []string{"csagent", "csfalcon", "csdevicecontrol", "csfalconcontainer", "crowdstrike"},
		Procs:    []string{"csfalconservice", "csdevicecontrol", "csfalconcontainer"},
		Drivers:  []string{"csagent", "csdevicecontrol", "csboot", "csmon", "csknl"},
	},
	{
		Key: "sentinelone", Name: "SentinelOne Singularity", Types: []string{"EDR", "XDR"},
		Names:    []string{"sentinelone", "sentinel agent", "sentinelone singularity", "singularity xdr"},
		Services: []string{"sentinelagent", "sentinelone", "sentinelhelperservice", "sentinelstaticengine", "sentineldevicestate"},
		Procs:    []string{"sentinelagent", "sentinelservicehost", "sentinelstaticengine", "sentinelhelperservice"},
		Drivers:  []string{"sentinelmonitor", "sentineldevicestate", "sentinelone"},
	},
	{
		Key: "paloalto-cortex", Name: "Palo Alto Cortex XDR", Types: []string{"EDR", "XDR"},
		Names:    []string{"cortex xdr", "palo alto networks", "palo alto cortex", "traps", "cortex edr"},
		Services: []string{"cortexxdr", "cyvera", "traps", "cortexxdrservice"},
		Procs:    []string{"cortexxdr", "traps", "cyveraservice", "cyverak"},
		Drivers:  []string{"cyverak", "cyvrmtgmt", "cyvrwfp"},
	},
	{
		Key: "trendmicro", Name: "Trend Micro", Types: []string{"AV", "EDR", "XDR"},
		Names:    []string{"trend micro", "apex one", "vision one", "officescan", "deep security", "worry-free"},
		Services: []string{"ofcservice", "tmlisten", "ntrtscan", "tmccsf", "apexone", "tmntsrv", "tmbmserver"},
		Procs:    []string{"ntrtscan", "tmccsf", "pccntmon", "tmbmsrv", "ofcservice"},
		Drivers:  []string{"tmfilter", "tmapex", "tmxpflt", "tmlwf"},
	},
	{
		Key: "sophos", Name: "Sophos", Types: []string{"AV", "EDR", "XDR"},
		Names:    []string{"sophos", "intercept x", "sophos central", "sophos endpoint"},
		Services: []string{"sophosed", "sophoshealthsvc", "sophosfilescanner", "sntpservice", "sophosmcsagent", "sophoscleanmservice", "sophosautoupdate"},
		Procs:    []string{"sophoshealth", "sophosfilescanner", "sophosui", "sophosmcsagent"},
		Drivers:  []string{"savonaccess", "sophosclean"},
	},
	{
		Key: "trellix", Name: "Trellix / McAfee", Types: []string{"AV", "EDR", "XDR"},
		Names:    []string{"trellix", "mcafee", "mvision", "endpoint security platform"},
		Services: []string{"mfevtp", "mcafeeframework", "masvc", "macmnsvc", "mfetp", "mfemms", "trellixagent", "mfeconnector"},
		Procs:    []string{"mfemms", "mcshield", "mctray", "masvc", "mfevtps", "mfeann", "trellix"},
		Drivers:  []string{"mfehidk", "mfeavfk", "mfebopk", "mferkdk", "mfesmfk", "mfeapfk", "mfeelam"},
	},
	{
		Key: "symantec", Name: "Symantec / Broadcom", Types: []string{"AV", "EDR"},
		Names:    []string{"symantec", "broadcom", "endpoint protection"},
		Services: []string{"sepmasterservice", "symantec", "ccsvchst", "smcservice", "sepscanservice"},
		Procs:    []string{"ccsvchst", "smc", "rtvscan", "sepmaster", "symcorpui"},
		Drivers:  []string{"symevent", "symefa", "srtsp"},
	},
	{
		Key: "carbonblack", Name: "Carbon Black", Types: []string{"EDR"},
		Names:    []string{"carbon black", "vmware carbon black", "cbsensor", "carbonblack"},
		Services: []string{"carbonblack", "cbdefense", "cbsensor"},
		Procs:    []string{"repmgr", "cbsensor", "cbdefense"},
		Drivers:  []string{"cbk", "carbonblackk", "cbfs", "cbstream"},
	},
	{
		Key: "cybereason", Name: "Cybereason", Types: []string{"EDR", "XDR"},
		Names:    []string{"cybereason"},
		Services: []string{"cybereasonactiveprobe", "cybereasonsensor", "cybereason"},
		Procs:    []string{"cybereasonactiveprobe"},
	},
	{
		Key: "elastic", Name: "Elastic Defend", Types: []string{"EDR"},
		Names:    []string{"elastic defend", "elastic endpoint", "elastic security"},
		Services: []string{"elasticendpoint", "elastic-agent"},
		Procs:    []string{"elastic-endpoint", "elastic-agent"},
	},
	{
		Key: "harfanglab", Name: "HarfangLab", Types: []string{"EDR", "XDR"},
		Names:    []string{"harfanglab", "harfang lab"},
		Services: []string{"harfangleb", "harfanglab"},
		Procs:    []string{"harfanglab", "harfangleb"},
	},
	{
		Key: "kaspersky", Name: "Kaspersky", Types: []string{"AV", "EDR", "XDR"},
		Names:    []string{"kaspersky", "kaspersky endpoint", "kaspersky edr"},
		Services: []string{"avp", "klflt", "kl1", "klnagent", "kasperskylab"},
		Procs:    []string{"avp", "klnagent", "kavfsgt"},
		Drivers:  []string{"klif", "klflt", "klhk", "klkbdflt", "klupd", "klbackupflt"},
	},
	{
		Key: "eset", Name: "ESET", Types: []string{"AV", "EDR"},
		Names:    []string{"eset", "eset security", "eset endpoint"},
		Services: []string{"ekrn", "esetservice", "eraagent"},
		Procs:    []string{"ekrn", "egui", "eraagent"},
		Drivers:  []string{"ehdrv", "eelam", "epfw"},
	},
	{
		Key: "bitdefender", Name: "Bitdefender", Types: []string{"AV", "EDR", "XDR"},
		Names:    []string{"bitdefender", "gravityzone", "bitdefender endpoint"},
		Services: []string{"vsserv", "bdagent", "epsecurityservice", "bitdefender"},
		Procs:    []string{"vsserv", "bdagent", "epsecurityservice", "bdservicehost"},
		Drivers:  []string{"bdselfpr", "bdfileprotect", "bdprivmon"},
	},
	{
		Key: "checkpoint", Name: "Check Point Harmony", Types: []string{"AV", "EDR", "XDR"},
		Names:    []string{"check point", "checkpoint", "harmony endpoint", "zonealarm"},
		Services: []string{"cpda", "cpmonitor", "checkpoint", "cptray", "epclientservice"},
		Procs:    []string{"cpda", "cptray", "cpmonitor"},
	},
	{
		Key: "fortinet", Name: "Fortinet FortiEDR / FortiClient", Types: []string{"AV", "EDR", "XDR"},
		Names:    []string{"fortiedr", "fortinet", "forticlient", "fortixdr"},
		Services: []string{"fortiedrcollectorservice", "fortiedr", "forticlient", "fa_scheduler", "fortiesnac"},
		Procs:    []string{"fortiedrcollector", "forticlient", "fortitray"},
	},
	{
		Key: "cisco", Name: "Cisco Secure Endpoint", Types: []string{"AV", "EDR"},
		Names:    []string{"cisco secure endpoint", "amp for endpoints", "cisco amp", "immunet", "sourcefire"},
		Services: []string{"ciscoamp", "csc_vbs", "amp"},
		Procs:    []string{"iptray", "csc", "ampdaemon"},
	},
	{
		Key: "cylance", Name: "BlackBerry Cylance", Types: []string{"AV", "EDR"},
		Names:    []string{"cylance", "blackberry", "cylanceprotect"},
		Services: []string{"cylancesvc", "cylance", "cylanceui"},
		Procs:    []string{"cylancesvc", "cylanceui"},
		Drivers:  []string{"cyprotectdrv", "cyoptics"},
	},
	{
		Key: "huntress", Name: "Huntress", Types: []string{"EDR"},
		Names:    []string{"huntress"},
		Services: []string{"huntressagent", "huntressupdater", "huntressrio"},
		Procs:    []string{"huntressagent", "huntressupdater"},
	},
	{
		Key: "arcticwolf", Name: "Arctic Wolf", Types: []string{"EDR", "XDR"},
		Names:    []string{"arctic wolf", "arcticwolf"},
		Services: []string{"arcticwolf", "awagent"},
		Procs:    []string{"arcticwolf", "awagent"},
	},
	{
		Key: "rapid7", Name: "Rapid7 Insight Agent", Types: []string{"EDR"},
		Names:    []string{"rapid7", "insight agent"},
		Services: []string{"ir_agent", "rapid7"},
		Procs:    []string{"ir_agent"},
	},
	{
		Key: "tanium", Name: "Tanium", Types: []string{"XDR"},
		Names:    []string{"tanium"},
		Services: []string{"taniumclient", "taniumcx"},
		Procs:    []string{"taniumclient", "taniumcx"},
	},
	{
		Key: "cynet", Name: "Cynet 360", Types: []string{"EDR", "XDR"},
		Names:    []string{"cynet"},
		Services: []string{"cynet", "cynetagent"},
		Procs:    []string{"cynet", "cynetagent"},
	},
	{
		Key: "acronis", Name: "Acronis Cyber Protect", Types: []string{"AV", "EDR"},
		Names:    []string{"acronis"},
		Services: []string{"acronis", "acronisagent"},
		Procs:    []string{"acronis", "trueimg"},
	},
	{
		Key: "vipre", Name: "VIPRE", Types: []string{"AV", "EDR"},
		Names:    []string{"vipre"},
		Services: []string{"vipre", "sbamsvc", "vipreagentsvc"},
		Procs:    []string{"sbamsvc", "vipre"},
	},
	{
		Key: "webroot", Name: "Webroot", Types: []string{"AV"},
		Names:    []string{"webroot"},
		Services: []string{"webroot", "wrsvc", "wrssd"},
		Procs:    []string{"wrsvc", "wrssd"},
	},
	{
		Key: "malwarebytes", Name: "Malwarebytes", Types: []string{"AV", "EDR"},
		Names:    []string{"malwarebytes"},
		Services: []string{"mbamservice", "malwarebytes"},
		Procs:    []string{"mbamservice", "mbamtray"},
	},
	{
		Key: "avast", Name: "Avast", Types: []string{"AV"},
		Names:    []string{"avast"},
		Services: []string{"avastsvc", "avast! antivirus", "avastantivirus"},
		Procs:    []string{"avastui", "afwserv", "aswidsagent"},
		Drivers:  []string{"aswfsblk", "aswmonflt", "aswbuniv"},
	},
	{
		Key: "avg", Name: "AVG", Types: []string{"AV"},
		Names:    []string{"avg antivirus", "avg internet security", "avg ultimate", "avg secure browser"},
		Services: []string{"avg antivirus", "avgsvc"},
		Procs:    []string{"avgui", "avgsvc"},
		Drivers:  []string{"avgntflt", "avgmfx86"},
	},
	{
		Key: "avira", Name: "Avira", Types: []string{"AV"},
		Names:    []string{"avira"},
		Services: []string{"avira", "aviraservicehost"},
		Procs:    []string{"avguard", "avgnt", "avira"},
	},
	{
		Key: "gdata", Name: "G Data", Types: []string{"AV"},
		Names:    []string{"g data", "gdata"},
		Services: []string{"g data", "gdata"},
		Procs:    []string{"gdata"},
	},
	{
		Key: "fsecure", Name: "F-Secure / WithSecure", Types: []string{"AV", "EDR"},
		Names:    []string{"f-secure", "fsecure", "withsecure"},
		Services: []string{"f-secure", "fsav", "fsma", "withsecure"},
		Procs:    []string{"fshoster", "fsav", "fsguid"},
	},
	{
		Key: "comodo", Name: "Comodo / Xcitium", Types: []string{"AV", "EDR"},
		Names:    []string{"comodo", "xcitium"},
		Services: []string{"cmdagent", "comodo", "xcitium"},
		Procs:    []string{"cmdagent", "cis", "xcitium"},
		Drivers:  []string{"cmdguard"},
	},
	{
		Key: "drweb", Name: "Dr.Web", Types: []string{"AV"},
		Names:    []string{"dr.web", "drweb"},
		Services: []string{"dr.web", "drweb"},
		Procs:    []string{"drweb", "drwsc"},
	},
	{
		Key: "emsisoft", Name: "Emsisoft", Types: []string{"AV", "EDR"},
		Names:    []string{"emsisoft"},
		Services: []string{"emsisoft", "a2service"},
		Procs:    []string{"a2guard", "a2service"},
	},
	{
		Key: "panda", Name: "Panda / WatchGuard", Types: []string{"AV", "EDR"},
		Names:    []string{"panda security", "panda endpoint", "watchguard", "panda adaptivedefense"},
		Services: []string{"panda", "psanhost", "pandaurlfilter"},
		Procs:    []string{"psanhost", "pandainfo"},
	},
	{
		Key: "quickheal", Name: "Quick Heal", Types: []string{"AV"},
		Names:    []string{"quick heal", "quickheal"},
		Services: []string{"quickheal", "qhwatchdog", "quickhealprodserv"},
		Procs:    []string{"quickheal", "qhwatchdog"},
	},
	{
		Key: "seqrite", Name: "Seqrite", Types: []string{"AV", "EDR"},
		Names:    []string{"seqrite"},
		Services: []string{"seqrite", "seqriteendpoint"},
		Procs:    []string{"seqrite"},
	},
	{
		Key: "escan", Name: "eScan", Types: []string{"AV"},
		Names:    []string{"escan"},
		Services: []string{"escan", "escansrv"},
		Procs:    []string{"escan"},
	},
	{
		Key: "k7", Name: "K7 Security", Types: []string{"AV"},
		Names:    []string{"k7 antivirus", "k7 security", "k7 endpoint", "k7 total security"},
		Services: []string{"k7security", "k7rtm"},
		Procs:    []string{"k7rtm", "k7security"},
	},
	{
		Key: "norton", Name: "Norton", Types: []string{"AV"},
		Names:    []string{"norton", "norton security", "norton 360"},
		Services: []string{"norton", "nav"},
		Procs:    []string{"nortonsecurity", "navw32"},
	},
	{
		Key: "totalav", Name: "TotalAV", Types: []string{"AV"},
		Names:    []string{"totalav"},
		Services: []string{"totalav"},
		Procs:    []string{"totalav"},
	},
}

// ---------------------------------------------------------------------------
// Classification
// ---------------------------------------------------------------------------

func decodeWSCState(state int64) (enabled bool, defsCurrent bool, ok bool) {
	if state == 0 {
		return false, false, false
	}
	scanner := (state >> 8) & 0xFF
	defs := state & 0xFF
	return scanner != 0, defs == 0, true
}

func classify(raw *RawData) []Product {
	products := map[string]*Product{}
	order := []string{}

	get := func(key, name, vendor string, types []string) *Product {
		if p, ok := products[key]; ok {
			return p
		}
		p := &Product{Key: key, Name: name, Vendor: vendor, Types: append([]string(nil), types...)}
		products[key] = p
		order = append(order, key)
		return p
	}

	wscUsed := make([]bool, len(raw.SecurityCenter))

	for i := range vendorDefs {
		v := &vendorDefs[i]

		type wscHit struct {
			index int
			item  WSCProduct
		}
		var wscHits []wscHit
		for wi, w := range raw.SecurityCenter {
			if w.Class != "AntiVirus" && w.Class != "AntiSpyware" {
				continue
			}
			if matchAny(w.DisplayName, v.Names) {
				wscHits = append(wscHits, wscHit{wi, w})
				wscUsed[wi] = true
			}
		}

		var svcHits []ServiceInfo
		for _, s := range raw.Services {
			if matchAny(s.Name, v.Services) {
				svcHits = append(svcHits, s)
			}
		}
		var drvHits []DriverInfo
		for _, d := range raw.Drivers {
			if matchAny(d.Name, v.Drivers) {
				drvHits = append(drvHits, d)
			}
		}
		var prcHits []ProcessInfo
		for _, pr := range raw.Processes {
			if matchAny(pr.Name, v.Procs) {
				prcHits = append(prcHits, pr)
			}
		}
		var swHits []SoftwareInfo
		for _, s := range raw.Software {
			if matchAny(s.Name, v.Names) {
				swHits = append(swHits, s)
			}
		}

		if len(wscHits) == 0 && len(svcHits) == 0 && len(drvHits) == 0 && len(prcHits) == 0 && len(swHits) == 0 {
			continue
		}

		p := get(v.Key, v.Name, v.Name, v.Types)

		// --- Security Center registration ---
		seenWSC := map[string]bool{}
		wscEnabled := false
		wscDisabled := false
		for _, h := range wscHits {
			key := normalizeName(h.item.DisplayName)
			if seenWSC[key] {
				continue
			}
			seenWSC[key] = true
			p.Registered = true
			enabled, defsCurrent, ok := decodeWSCState(h.item.ProductState)
			if ok {
				p.WSCState = fmt.Sprintf("0x%06X", h.item.ProductState)
				if enabled {
					wscEnabled = true
				} else {
					wscDisabled = true
				}
				if !defsCurrent {
					p.Notes = append(p.Notes, "Security Center รายงานลายเซ็นไม่อัปเดต")
				}
			}
			p.Evidence = append(p.Evidence, "Security Center: "+h.item.DisplayName)
		}

		// --- services ---
		running, stopped := 0, 0
		for _, s := range svcHits {
			p.Services = addUnique(p.Services, s.Name)
			p.Evidence = append(p.Evidence, fmt.Sprintf("Service: %s (%s)", s.Name, s.State))
			switch {
			case strings.EqualFold(s.State, "Running"):
				running++
			case strings.EqualFold(s.State, "Stopped"):
				stopped++
			}
			if s.PathName != "" && len(p.Paths) < 2 {
				p.Paths = addUnique(p.Paths, s.PathName)
			}
		}

		// --- drivers ---
		for _, d := range drvHits {
			p.Drivers = addUnique(p.Drivers, d.Name)
			p.Evidence = append(p.Evidence, fmt.Sprintf("Driver: %s (%s)", d.Name, d.State))
		}

		// --- processes ---
		for _, pr := range prcHits {
			p.Processes = addUnique(p.Processes, pr.Name)
			p.Evidence = append(p.Evidence, fmt.Sprintf("Process: %s (PID %d)", pr.Name, pr.ID))
		}

		// --- installed software ---
		for _, s := range swHits {
			p.Software = addUnique(p.Software, s.Name)
			p.Evidence = append(p.Evidence, "Installed: "+s.Name)
			if p.Version == "" && s.Version != "" {
				p.Version = s.Version
			}
		}

		// --- consolidated status ---
		p.Status = decideStatus(raw, p, len(wscHits) > 0, wscEnabled, wscDisabled, running, stopped, len(swHits) > 0)
		p.Detail = describeStatus(raw, p, running, stopped)
		p.Signature, p.SigClass = signatureInfo(raw, p)

		if p.Registered && len(p.Services) == 0 && len(p.Processes) == 0 {
			p.Notes = append(p.Notes, "ไม่พบ service/process ของผลิตภัณฑ์ — สถานะอ้างอิงจาก Windows Security Center")
		}

		if p.Key == "microsoft-defender" {
			if defenderHasEDR(raw) {
				p.AddType("EDR")
				p.AddType("XDR")
				p.Notes = append(p.Notes, "พบองค์ประกอบ Microsoft Defender for Endpoint (Sense)")
			} else {
				p.Notes = append(p.Notes, "ไม่พบ Microsoft Defender for Endpoint (เฉพาะ Defender Antivirus)")
			}
			if raw.Defender != nil && raw.Defender.Available {
				d := raw.Defender
				if d.AMRunningMode != "" {
					p.Notes = append(p.Notes, "AMRunningMode: "+d.AMRunningMode)
				}
				if !d.IsTamperProtected && d.AMServiceEnabled {
					p.Notes = append(p.Notes, "Tamper Protection ปิดอยู่")
				}
				if raw.DefenderPrefs != nil && raw.DefenderPrefs.Available {
					pr := raw.DefenderPrefs
					total := pr.ExclusionPathCount + pr.ExclusionExtensionCount + pr.ExclusionProcessCount + pr.ExclusionIPCount
					if total > 0 {
						p.Notes = append(p.Notes, fmt.Sprintf("Defender exclusions: %d รายการ (path %d, ext %d, process %d, IP %d)",
							total, pr.ExclusionPathCount, pr.ExclusionExtensionCount, pr.ExclusionProcessCount, pr.ExclusionIPCount))
					}
				}
			}
		}

		if p.Registered && p.Status == "Disabled" {
			p.Notes = append(p.Notes, "ลงทะเบียนใน Windows Security Center แต่ถูกปิดใช้งาน")
		}
	}

	// --- Security Center products not recognised by the vendor database ---
	for i, w := range raw.SecurityCenter {
		if w.Class != "AntiVirus" && w.Class != "AntiSpyware" {
			continue
		}
		if wscUsed[i] {
			continue
		}
		display := strings.TrimSpace(w.DisplayName)
		if display == "" {
			continue
		}
		key := "wsc-" + normalizeName(display)
		if _, ok := products[key]; ok {
			continue
		}
		p := get(key, display, "ไม่ทราบผู้ผลิต", []string{"AV"})
		p.Registered = true
		enabled, defsCurrent, ok := decodeWSCState(w.ProductState)
		p.WSCState = fmt.Sprintf("0x%06X", w.ProductState)
		if ok {
			if enabled {
				p.Status = "Active"
			} else {
				p.Status = "Disabled"
			}
			if !defsCurrent {
				p.Notes = append(p.Notes, "Security Center รายงานลายเซ็นไม่อัปเดต")
			}
		} else {
			p.Status = "Unknown"
		}
		p.Detail = "ลงทะเบียนใน Windows Security Center (ไม่อยู่ในฐานข้อมูลผู้ผลิต)"
		p.Evidence = append(p.Evidence, "Security Center: "+display)
		p.Signature = "ไม่ทราบ"
		p.SigClass = "muted"
		// Try to enrich version from installed software of the same name.
		for _, s := range raw.Software {
			if strings.EqualFold(strings.TrimSpace(s.Name), display) && s.Version != "" {
				p.Version = s.Version
				break
			}
		}
		if p.Version == "" {
			p.Version = "—"
		}
	}

	// --- strong generic software matches (unknown vendor) ---
	for _, s := range raw.Software {
		if !looksLikeSecurityProduct(s.Name) {
			continue
		}
		matched := false
		for _, p := range products {
			for _, known := range p.Software {
				if known == s.Name {
					matched = true
					break
				}
			}
			if matched {
				break
			}
		}
		if matched {
			continue
		}
		key := "sw-" + normalizeName(s.Name)
		if _, ok := products[key]; ok {
			continue
		}
		types := []string{"AV"}
		low := strings.ToLower(s.Name)
		if strings.Contains(low, "xdr") {
			types = []string{"XDR"}
		} else if strings.Contains(low, "edr") {
			types = []string{"EDR"}
		}
		p := get(key, s.Name, "ไม่ทราบผู้ผลิต", types)
		p.Status = "Installed"
		p.Detail = "พบเฉพาะรายการติดตั้ง ไม่พบ service/WSC"
		p.Version = s.Version
		if p.Version == "" {
			p.Version = "—"
		}
		p.Signature = "ไม่ทราบ"
		p.SigClass = "muted"
		p.Software = append(p.Software, s.Name)
		p.Evidence = append(p.Evidence, "Installed: "+s.Name)
		if s.Publisher != "" {
			p.Notes = append(p.Notes, "Publisher: "+s.Publisher)
		}
	}

	// Order: active first, then name.
	out := make([]Product, 0, len(products))
	for _, key := range order {
		out = append(out, *products[key])
	}
	sort.SliceStable(out, func(i, j int) bool {
		ri, rj := statusRank(out[i].Status), statusRank(out[j].Status)
		if ri != rj {
			return ri < rj
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out
}

func statusRank(status string) int {
	switch status {
	case "Active":
		return 0
	case "Running":
		return 1
	case "Passive":
		return 2
	case "Stopped":
		return 3
	case "Disabled":
		return 4
	case "Installed":
		return 5
	default:
		return 6
	}
}

func decideStatus(raw *RawData, p *Product, hasWSC, wscEnabled, wscDisabled bool, running, stopped int, hasSoftware bool) string {
	if p.Key == "microsoft-defender" && raw.Defender != nil && raw.Defender.Available {
		d := raw.Defender
		mode := strings.ToLower(d.AMRunningMode)
		switch {
		case !d.AMServiceEnabled && !d.AntivirusEnabled:
			return "Disabled"
		case strings.Contains(mode, "passive"):
			return "Passive"
		case d.AntivirusEnabled:
			return "Active"
		default:
			return "Disabled"
		}
	}
	if hasWSC {
		if wscEnabled {
			if running == 0 && stopped > 0 {
				return "Stopped"
			}
			return "Active"
		}
		if wscDisabled {
			return "Disabled"
		}
	}
	if running > 0 {
		return "Running"
	}
	if stopped > 0 {
		return "Stopped"
	}
	if hasSoftware {
		return "Installed"
	}
	return "Unknown"
}

func describeStatus(raw *RawData, p *Product, running, stopped int) string {
	parts := []string{}
	if p.Registered {
		state := p.WSCState
		parts = append(parts, "Security Center "+state)
	}
	if running > 0 || stopped > 0 {
		parts = append(parts, fmt.Sprintf("service running %d / stopped %d", running, stopped))
	}
	if p.Key == "microsoft-defender" && raw.Defender != nil && raw.Defender.Available {
		d := raw.Defender
		rtp := "off"
		if d.RealTimeProtectionEnabled {
			rtp = "on"
		}
		parts = append(parts, "RTP "+rtp)
		if d.AMRunningMode != "" {
			parts = append(parts, "mode "+d.AMRunningMode)
		}
	}
	if len(parts) == 0 {
		if len(p.Software) > 0 {
			return "พบเฉพาะรายการติดตั้ง (ไม่พบ service/WSC)"
		}
		return "ไม่พบข้อมูลสถานะที่ชัดเจน"
	}
	return strings.Join(parts, " · ")
}

func signatureInfo(raw *RawData, p *Product) (string, string) {
	if p.Key == "microsoft-defender" && raw.Defender != nil && raw.Defender.Available {
		d := raw.Defender
		if d.AntivirusSignatureVersion == "" {
			return "ไม่พร้อมใช้งาน", "muted"
		}
		out := d.AntivirusSignatureVersion
		if d.AntivirusSignatureLastUpdated != "" {
			if ts, ok := parseAnyTime(d.AntivirusSignatureLastUpdated); ok {
				out += " · " + ts.Local().Format("2006-01-02")
				if days := int(time.Since(ts).Hours() / 24); days > 7 {
					return out, "warn"
				}
			}
		}
		if d.DefenderSignaturesOutOfDate {
			return out, "warn"
		}
		return out, "ok"
	}
	if p.Registered {
		if p.SigClass == "warn" {
			return "outdated (ตาม Security Center)", "warn"
		}
		return "current (ตาม Security Center)", "ok"
	}
	if p.Version != "" && p.Version != "—" {
		return "ไม่ทราบ", "muted"
	}
	return "ไม่ทราบ", "muted"
}

func defenderHasEDR(raw *RawData) bool {
	for _, s := range raw.Services {
		switch strings.ToLower(s.Name) {
		case "sense", "mssense":
			return true
		}
	}
	for _, p := range raw.Processes {
		n := normalizeName(p.Name)
		if n == "mssense" || n == "senseir" {
			return true
		}
	}
	return false
}

func looksLikeSecurityProduct(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "" {
		return false
	}
	exclude := []string{"windows security", "security update", "microsoft defender", "windows defender", "security health", "windows malicious software removal tool"}
	for _, e := range exclude {
		if strings.Contains(low, e) {
			return false
		}
	}
	keywords := []string{"antivirus", "anti-virus", "endpoint protection", "endpoint security", " edr", " xdr", "edr ", "xdr "}
	for _, k := range keywords {
		if strings.Contains(low, k) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Time helpers
// ---------------------------------------------------------------------------

func parseAnyTime(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, false
	}
	layouts := []string{
		time.RFC3339,
		"2006-01-02T15:04:05Z",
		"2006-01-02T15:04:05.0000000Z",
		"2006-01-02 15:04:05",
		"2006-01-02",
		"1/2/2006",
		"01/02/2006",
	}
	for _, l := range layouts {
		if t, err := time.Parse(l, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

func humanizeDuration(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	days := int(d.Hours()) / 24
	hours := int(d.Hours()) % 24
	mins := int(d.Minutes()) % 60
	if days > 0 {
		return fmt.Sprintf("%d วัน %d ชั่วโมง", days, hours)
	}
	if hours > 0 {
		return fmt.Sprintf("%d ชั่วโมง %d นาที", hours, mins)
	}
	return fmt.Sprintf("%d นาที", mins)
}

func formatGB(bytes int64) string {
	if bytes <= 0 {
		return "—"
	}
	return fmt.Sprintf("%.1f GB", float64(bytes)/(1024*1024*1024))
}
