// Package envprofile builds a realistic, non-virtualized host fingerprint that
// the guest-side monitoring agent should *present* to the analyzed sample.
//
// IMPORTANT (compliance): every value produced by this package is derived from
// the curated HardwareCatalog below, which lists only factual, publicly-known
// consumer hardware identifiers (vendor + model strings and MAC organization
// prefixes). These are facts about real products, not code, logos, or assets of
// any sandbox, inventory tool, or vendor project. The catalog is the "real
// hardware inventory" EagleSandbox consults so that generated profiles look
// like ordinary, diverse workstations rather than a clean VM snapshot. The
// selection logic is original; nothing is copied from any third-party sandbox
// project.
package envprofile

// OUIRecord pairs a 6-hex-digit MAC organizationally unique identifier with the
// real consumer vendor it belongs to. Using consumer OUIs (never virtualization
// vendor OUIs) keeps generated profiles free of the classic "virtual MAC" tell.
type OUIRecord struct {
	OUI    string // 6 uppercase hex chars, e.g. "ACBC32"
	Vendor string
}

// HardwareCatalog is a curated, vendor-neutral inventory of real consumer
// hardware. It is intentionally diverse so that different analysis tasks get
// visibly different, plausible machines.
type HardwareCatalog struct {
	SystemManufacturers []string
	BiosVendors         []string
	BiosVersions        []string
	BiosReleaseDates    []string
	BoardVendors        []string
	BoardProducts       []string
	DiskModels          []string
	DiskSerialPrefixes  []string
	GpuModels           []string
	GpuDriverVersions   []string
	CpuModels           []string
	ConsumerOUI         []OUIRecord
	SoftwarePool        []string
}

// Catalog is the default inventory used by Generate. It is the only place that
// names real hardware; the rest of the package treats it as opaque data.
var Catalog = HardwareCatalog{
	SystemManufacturers: []string{
		"Dell Inc.", "LENOVO", "Hewlett-Packard", "ASUS",
		"MSI", "Acer", "Gigabyte Technology Co., Ltd.", "Intel Corporation",
		"Samsung Electronics", "Apple Inc.",
	},
	BiosVendors: []string{
		"American Megatrends Inc.", "Dell Inc.", "Insyde Corp.",
		"LENOVO", "Hewlett-Packard", "Phoenix Technologies LTD",
		"Intel Corporation", "Apple Inc.",
	},
	BiosVersions: []string{
		"1.2.3", "F.22", "A12", "P1.30", "2.18.0", "E16", "1.0.0", "1982-2021",
		"F.45", "A28", "1.7.0", "X64 v3.12",
	},
	BiosReleaseDates: []string{
		"03/12/2021", "07/25/2022", "11/09/2020", "01/18/2023",
		"05/30/2022", "09/14/2021", "12/02/2022", "02/07/2023",
	},
	BoardVendors: []string{
		"ASUSTeK COMPUTER INC.", "Gigabyte Technology Co., Ltd.",
		"Micro-Star International Co., Ltd.", "Dell Inc.",
		"Hewlett-Packard", "Intel Corporation", "LENOVO",
		"ASRock Incorporation",
	},
	BoardProducts: []string{
		"PRIME-B450M-A", "B360M DS3H", "Z390-A PRO", "X570 AORUS ELITE",
		"ROG STRIX B550-F GAMING", "H410M PRO", "Z490-A PRO", "B550M DS3H",
		"TUF GAMING X570-PLUS", "PRIME Z690-P", "B660M DS3H DDR4",
		"MPG B550 GAMING EDGE WIFI",
	},
	DiskModels: []string{
		"Samsung SSD 860 EVO 1TB", "Samsung SSD 970 EVO 500GB",
		"Crucial CT1000MX500SSD1", "WD Blue SN550 1TB",
		"Seagate ST1000DM010", "Kingston SA2000M8500G",
		"Western Digital WD10EZEX", "SK hynix BC711 NVMe 512GB",
		"SanDisk SSD PLUS 1TB", "Toshiba HDWL110",
	},
	DiskSerialPrefixes: []string{
		"S3Z", "2020", "WD", "ZA", "19", "S466", "00", "210", "5002", "1HG",
	},
	GpuModels: []string{
		"NVIDIA GeForce GTX 1660", "NVIDIA GeForce RTX 3060",
		"NVIDIA GeForce RTX 3070", "AMD Radeon RX 580",
		"AMD Radeon RX 6600", "Intel UHD Graphics 630",
		"Intel Iris Xe Graphics", "NVIDIA GeForce GTX 1050 Ti",
	},
	GpuDriverVersions: []string{
		"31.0.15.2802", "30.0.14.7212", "27.20.100.9466", "31.0.15.3598",
		"27.21.14.5671", "30.0.101.1404", "31.0.15.3623", "27.20.22001.1004",
	},
	CpuModels: []string{
		"Intel(R) Core(TM) i7-9700 CPU @ 3.00GHz",
		"Intel(R) Core(TM) i5-10400 CPU @ 2.90GHz",
		"Intel(R) Core(TM) i9-10900 CPU @ 2.80GHz",
		"Intel(R) Core(TM) i7-11700 CPU @ 2.50GHz",
		"AMD Ryzen 5 3600 6-Core Processor",
		"AMD Ryzen 7 3700X 8-Core Processor",
		"AMD Ryzen 9 5900X 12-Core Processor",
		"AMD Ryzen 5 5600X 6-Core Processor",
	},
	ConsumerOUI: []OUIRecord{
		{"ACBC32", "Apple"},
		{"F0BFBF", "Dell"},
		{"3C52A1", "HP"},
		{"A4C36B", "Intel"},
		{"50C7BF", "TP-Link"},
		{"10BF48", "ASUS"},
		{"28D244", "Lenovo"},
		{"A02BB8", "Netgear"},
		{"B0BEEC", "Realtek"},
		{"FC4DD6", "Cisco/Linksys"},
		{"9C93E4", "Samsung"},
		{"00E04C", "Realtek"},
		{"001BFC", "Dell"},
		{"B8AC6F", "Apple"},
		{"3859F9", "Acer"},
		{"D850E6", "MSI"},
		{"D8857E", "Gigabyte"},
		{"E0B94D", "ASRock"},
		{"74DA38", "Samsung"},
		{"0CC47A", "LG"},
	},
	SoftwarePool: []string{
		"Microsoft Office 2019", "Microsoft Office 365", "Google Chrome 120",
		"Mozilla Firefox 121", "Adobe Acrobat Reader", "7-Zip",
		"VLC media player", "Spotify", "Microsoft Teams", "Zoom",
		"Python 3.11", "Node.js 20", "WinRAR", "Slack", "Discord",
		"Adobe Photoshop 2023", "Steam", "Skype", "Dropbox", "OneDrive",
		"Kaspersky Free", "Malwarebytes", "Java 17", "Visual Studio Code",
		"Adobe Illustrator", "Notepad++", "Thunderbird",
	},
}
