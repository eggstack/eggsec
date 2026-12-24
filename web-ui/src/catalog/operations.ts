/** Operation pages mirrored from TUI `TabSpec` + wire multiplexers. */

export type FieldType =
  | "string"
  | "number"
  | "boolean"
  | "select"
  | "string-list";

export interface FormField {
  key: string;
  label: string;
  type: FieldType;
  required?: boolean;
  placeholder?: string;
  defaultValue?: string | number | boolean;
  options?: { value: string; label: string }[];
  help?: string;
}

export interface OperationVariant {
  id: string;
  label: string;
  capability: string;
  taskKind: string;
  fields: FormField[];
  buildParams: (values: Record<string, string | boolean | number>) => unknown;
}

export interface OperationPage {
  id: string;
  title: string;
  category: string;
  description: string;
  /** Cargo feature name when the tab is feature-gated in TUI builds. */
  compileFeature?: string;
  variants: OperationVariant[];
  /** UI-only / helper tabs — no daemon task submit. */
  uiOnly?: boolean;
  uiOnlyReason?: string;
}

function str(values: Record<string, string | boolean | number>, key: string): string | undefined {
  const v = values[key];
  if (v === "" || v === undefined) return undefined;
  return String(v);
}

function num(values: Record<string, string | boolean | number>, key: string): number | undefined {
  const v = values[key];
  if (v === "" || v === undefined) return undefined;
  return typeof v === "number" ? v : Number(v);
}

function bool(values: Record<string, string | boolean | number>, key: string): boolean | undefined {
  const v = values[key];
  if (typeof v === "boolean") return v;
  return undefined;
}

const targetField: FormField = {
  key: "target",
  label: "Target",
  type: "string",
  required: true,
  placeholder: "host, URL, or CIDR",
};

export const OPERATIONS: OperationPage[] = [
  {
    id: "dashboard",
    title: "Dashboard",
    category: "Dashboard",
    description: "Session overview, capabilities, and recent activity.",
    variants: [],
  },
  {
    id: "recon",
    title: "Recon",
    category: "Assessment",
    description: "Gather reconnaissance information about a target.",
    variants: [
      {
        id: "recon",
        label: "Reconnaissance",
        capability: "recon",
        taskKind: "Recon",
        fields: [
          targetField,
          {
            key: "modules",
            label: "Modules (comma-separated)",
            type: "string",
            placeholder: "dns, whois, ssl",
          },
        ],
        buildParams: (v) => ({
          target: str(v, "target")!,
          modules: str(v, "modules")
            ?.split(",")
            .map((s) => s.trim())
            .filter(Boolean),
        }),
      },
    ],
  },
  {
    id: "scan_ports",
    title: "Scan Ports",
    category: "Assessment",
    description: "Discover open ports and services on a host.",
    variants: [
      {
        id: "port-scan",
        label: "TCP/UDP port scan",
        capability: "port-scan",
        taskKind: "PortScan",
        fields: [
          targetField,
          {
            key: "ports",
            label: "Ports",
            type: "string",
            placeholder: "22 or 1-1024",
            defaultValue: "22",
          },
          {
            key: "scan_type",
            label: "Scan type",
            type: "select",
            options: [
              { value: "syn", label: "SYN (default)" },
              { value: "connect", label: "Connect" },
              { value: "null", label: "Null" },
              { value: "fin", label: "FIN" },
            ],
          },
          { key: "udp", label: "UDP scan", type: "boolean" },
          { key: "timeout_ms", label: "Timeout (ms)", type: "number" },
          { key: "concurrency", label: "Concurrency", type: "number" },
        ],
        buildParams: (v) => ({
          target: str(v, "target")!,
          ports: str(v, "ports"),
          scan_type: str(v, "scan_type"),
          udp: bool(v, "udp"),
          timeout_ms: num(v, "timeout_ms"),
          concurrency: num(v, "concurrency"),
        }),
      },
    ],
  },
  {
    id: "scan_endpoints",
    title: "Scan Endpoints",
    category: "Assessment",
    description: "Discover sensitive HTTP endpoints.",
    variants: [
      {
        id: "endpoint-scan",
        label: "Endpoint discovery",
        capability: "endpoint-scan",
        taskKind: "EndpointScan",
        fields: [
          { ...targetField, placeholder: "https://example.com" },
          { key: "wordlist", label: "Wordlist path", type: "string" },
          { key: "concurrency", label: "Concurrency", type: "number" },
          { key: "include_404", label: "Include 404 responses", type: "boolean" },
        ],
        buildParams: (v) => ({
          target: str(v, "target")!,
          wordlist: str(v, "wordlist"),
          concurrency: num(v, "concurrency"),
          include_404: bool(v, "include_404"),
        }),
      },
    ],
  },
  {
    id: "fingerprint",
    title: "Fingerprint",
    category: "Assessment",
    description: "Identify services on open ports (AMAP-style).",
    variants: [
      {
        id: "fingerprint",
        label: "Service fingerprint",
        capability: "fingerprint",
        taskKind: "Fingerprint",
        fields: [
          targetField,
          { key: "ports", label: "Ports", type: "string" },
          { key: "timeout_secs", label: "Timeout (s)", type: "number" },
        ],
        buildParams: (v) => ({
          target: str(v, "target")!,
          ports: str(v, "ports"),
          timeout_secs: num(v, "timeout_secs"),
        }),
      },
    ],
  },
  {
    id: "fuzz",
    title: "Fuzz",
    category: "Assessment",
    description: "Fuzz HTTP parameters and APIs for vulnerabilities.",
    variants: [
      {
        id: "fuzz",
        label: "HTTP fuzz",
        capability: "fuzz",
        taskKind: "Fuzz",
        fields: [
          { ...targetField, placeholder: "https://example.com/page?id=1" },
          { key: "payload_type", label: "Payload type", type: "string" },
          { key: "method", label: "HTTP method", type: "string", placeholder: "GET" },
          { key: "param", label: "Parameter name", type: "string" },
          { key: "threads", label: "Threads", type: "number" },
        ],
        buildParams: (v) => ({
          target: str(v, "target")!,
          payload_type: str(v, "payload_type"),
          method: str(v, "method"),
          param: str(v, "param"),
          threads: num(v, "threads"),
        }),
      },
    ],
  },
  {
    id: "waf",
    title: "WAF Detect",
    category: "Assessment",
    description: "Detect web application firewalls and fingerprint vendors.",
    variants: [
      {
        id: "waf",
        label: "WAF detection",
        capability: "waf",
        taskKind: "Waf",
        fields: [
          { ...targetField, placeholder: "https://example.com" },
          { key: "bypass_mode", label: "Bypass mode", type: "boolean" },
        ],
        buildParams: (v) => ({
          target: str(v, "target")!,
          bypass_mode: bool(v, "bypass_mode"),
        }),
      },
    ],
  },
  {
    id: "waf_stress",
    title: "WAF Stress",
    category: "Traffic",
    description: "Stress-test WAF thresholds (lab use).",
    variants: [
      {
        id: "waf-stress",
        label: "WAF stress",
        capability: "waf-stress",
        taskKind: "WafStress",
        fields: [
          { ...targetField, placeholder: "https://example.com" },
          { key: "requests", label: "Requests", type: "number" },
          { key: "concurrency", label: "Concurrency", type: "number" },
        ],
        buildParams: (v) => ({
          target: str(v, "target")!,
          requests: num(v, "requests"),
          concurrency: num(v, "concurrency"),
        }),
      },
    ],
  },
  {
    id: "scan",
    title: "Pipeline Scan",
    category: "Assessment",
    description: "Run a multi-stage security assessment pipeline.",
    variants: [
      {
        id: "pipeline",
        label: "Pipeline",
        capability: "pipeline",
        taskKind: "Pipeline",
        fields: [
          targetField,
          {
            key: "profile",
            label: "Scan profile",
            type: "select",
            options: [
              { value: "quick", label: "Quick" },
              { value: "full", label: "Full" },
              { value: "stealth", label: "Stealth" },
            ],
          },
          { key: "output_format", label: "Report format", type: "string", placeholder: "json" },
        ],
        buildParams: (v) => ({
          target: str(v, "target")!,
          profile: str(v, "profile"),
          output_format: str(v, "output_format"),
        }),
      },
    ],
  },
  {
    id: "load",
    title: "Load Test",
    category: "Traffic",
    description: "HTTP load testing and latency measurement.",
    variants: [
      {
        id: "load-test",
        label: "HTTP load",
        capability: "load-test",
        taskKind: "LoadTest",
        fields: [
          { ...targetField, placeholder: "https://example.com" },
          { key: "method", label: "Method", type: "string", placeholder: "GET" },
          { key: "connections", label: "Connections", type: "number" },
          { key: "duration_secs", label: "Duration (s)", type: "number" },
          { key: "rate_limit", label: "Rate limit (rps)", type: "number" },
        ],
        buildParams: (v) => ({
          target: str(v, "target")!,
          method: str(v, "method") ?? "GET",
          connections: num(v, "connections"),
          duration_secs: num(v, "duration_secs"),
          rate_limit: num(v, "rate_limit"),
        }),
      },
    ],
  },
  {
    id: "stress",
    title: "Stress Test",
    category: "Traffic",
    description: "Network stress simulation (requires stress-testing feature).",
    compileFeature: "stress-testing",
    variants: [
      {
        id: "stress-test",
        label: "Stress flood",
        capability: "stress-test",
        taskKind: "StressTest",
        fields: [
          targetField,
          {
            key: "flood_type",
            label: "Flood type",
            type: "select",
            options: [
              { value: "http", label: "HTTP" },
              { value: "syn", label: "SYN" },
              { value: "udp", label: "UDP" },
            ],
          },
          { key: "rate_pps", label: "Rate (pps)", type: "number" },
          { key: "duration_secs", label: "Duration (s)", type: "number" },
        ],
        buildParams: (v) => ({
          target: str(v, "target")!,
          flood_type: str(v, "flood_type") ?? "http",
          rate_pps: num(v, "rate_pps"),
          duration_secs: num(v, "duration_secs"),
        }),
      },
    ],
  },
  {
    id: "packet",
    title: "Packet Inspection",
    category: "Traffic",
    description: "Capture, trace, and craft packets (daemon lab capabilities).",
    compileFeature: "packet-inspection",
    variants: [
      {
        id: "packet-capture",
        label: "Capture",
        capability: "packet-capture",
        taskKind: "PacketCapture",
        fields: [
          {
            key: "interface",
            label: "Interface",
            type: "string",
            required: true,
            placeholder: "eth0 or fixture (demo)",
            help: "Scope target for enforcement; use fixture with EGGSEC_ALLOW_DEMO_FIXTURE=1.",
          },
          { key: "filter", label: "BPF filter", type: "string" },
          { key: "max_packets", label: "Max packets", type: "number", defaultValue: 50 },
          { key: "promiscuous", label: "Promiscuous", type: "boolean" },
        ],
        buildParams: (v) => ({
          interface: str(v, "interface"),
          filter: str(v, "filter"),
          max_packets: num(v, "max_packets") ?? 50,
          promiscuous: bool(v, "promiscuous"),
        }),
      },
      {
        id: "traceroute",
        label: "Traceroute",
        capability: "traceroute",
        taskKind: "PacketTraceroute",
        fields: [
          targetField,
          { key: "max_hops", label: "Max hops", type: "number" },
        ],
        buildParams: (v) => ({
          target: str(v, "target")!,
          max_hops: num(v, "max_hops"),
        }),
      },
      {
        id: "packet-send",
        label: "Send packet",
        capability: "packet-send",
        taskKind: "PacketSend",
        fields: [
          targetField,
          {
            key: "protocol",
            label: "Protocol",
            type: "select",
            required: true,
            options: [
              { value: "tcp", label: "TCP" },
              { value: "udp", label: "UDP" },
              { value: "icmp", label: "ICMP" },
            ],
          },
          { key: "port", label: "Port", type: "number" },
          { key: "payload", label: "Payload (hex)", type: "string" },
        ],
        buildParams: (v) => ({
          target: str(v, "target")!,
          protocol: str(v, "protocol") ?? "tcp",
          port: num(v, "port"),
          payload: str(v, "payload"),
        }),
      },
    ],
  },
  {
    id: "wireless",
    title: "Wireless / BLE",
    category: "Assessment",
    description: "Wi-Fi reconnaissance, adapter inventory, LAN discovery, and BLE scan.",
    compileFeature: "wireless",
    variants: [
      {
        id: "wireless-inventory",
        label: "Adapter inventory",
        capability: "wireless-inventory",
        taskKind: "WirelessInventory",
        fields: [],
        buildParams: () => ({}),
      },
      {
        id: "wireless",
        label: "Wi-Fi scan",
        capability: "wireless",
        taskKind: "Wireless",
        fields: [
          {
            key: "interface",
            label: "Interface",
            type: "string",
            required: true,
            placeholder: "wlan0 or fixture (demo)",
            help: "Scope target for enforcement; use fixture with EGGSEC_ALLOW_DEMO_FIXTURE=1.",
          },
          { key: "duration_secs", label: "Duration (s)", type: "number", defaultValue: 5 },
        ],
        buildParams: (v) => ({
          interface: str(v, "interface"),
          duration_secs: num(v, "duration_secs") ?? 5,
        }),
      },
      {
        id: "ble-scan",
        label: "BLE scan",
        capability: "ble-scan",
        taskKind: "BleScan",
        fields: [
          { key: "duration_secs", label: "Duration (s)", type: "number" },
          { key: "dry_run", label: "Dry run", type: "boolean" },
        ],
        buildParams: (v) => ({
          duration_secs: num(v, "duration_secs"),
          dry_run: bool(v, "dry_run") ?? true,
        }),
      },
      {
        id: "lan-discover",
        label: "LAN discover",
        capability: "lan-discover",
        taskKind: "LanDiscover",
        fields: [
          { key: "interface", label: "Interface", type: "string" },
          {
            key: "depth",
            label: "Depth",
            type: "string",
            defaultValue: "enriched",
            help: "Use enriched for mDNS/SSDP merge (recommended with lab fixtures).",
          },
          { key: "dry_run", label: "Dry run", type: "boolean", defaultValue: true },
        ],
        buildParams: (v) => ({
          interface: str(v, "interface"),
          depth: str(v, "depth") ?? "enriched",
          dry_run: bool(v, "dry_run") ?? true,
        }),
      },
      {
        id: "lan-scan",
        label: "LAN scan",
        capability: "lan-scan",
        taskKind: "LanScan",
        fields: [
          { key: "subnet", label: "Subnet (/24)", type: "string", placeholder: "192.168.1.0/24" },
          { key: "interface", label: "Interface (MAC enrichment)", type: "string" },
          { key: "max_hosts", label: "Max hosts", type: "number", defaultValue: 32 },
          { key: "dry_run", label: "Dry run", type: "boolean" },
        ],
        buildParams: (v) => ({
          subnet: str(v, "subnet"),
          interface: str(v, "interface"),
          max_hosts: num(v, "max_hosts") ?? 32,
          dry_run: bool(v, "dry_run") ?? false,
        }),
      },
      {
        id: "dhcp-rogue-check",
        label: "DHCP rogue check",
        capability: "dhcp-rogue-check",
        taskKind: "DhcpRogueCheck",
        fields: [
          { key: "interface", label: "Interface", type: "string" },
          { key: "dry_run", label: "Dry run", type: "boolean" },
        ],
        buildParams: (v) => ({
          interface: str(v, "interface"),
          dry_run: bool(v, "dry_run") ?? false,
        }),
      },
      {
        id: "dns-trust-check",
        label: "DNS trust check",
        capability: "dns-trust-check",
        taskKind: "DnsTrustCheck",
        fields: [{ key: "dry_run", label: "Dry run", type: "boolean" }],
        buildParams: (v) => ({
          dry_run: bool(v, "dry_run") ?? false,
        }),
      },
      {
        id: "lan-exposed-services",
        label: "LAN exposed services",
        capability: "lan-exposed-services",
        taskKind: "LanExposedServices",
        fields: [
          { key: "subnet", label: "Subnet (/24)", type: "string" },
          { key: "max_hosts", label: "Max hosts", type: "number", defaultValue: 32 },
          { key: "dry_run", label: "Dry run", type: "boolean" },
        ],
        buildParams: (v) => ({
          subnet: str(v, "subnet"),
          max_hosts: num(v, "max_hosts") ?? 32,
          dry_run: bool(v, "dry_run") ?? false,
        }),
      },
    ],
  },
  {
    id: "graphql",
    title: "GraphQL",
    category: "Assessment",
    description: "GraphQL security tests.",
    variants: [
      {
        id: "graphql",
        label: "GraphQL test",
        capability: "graphql",
        taskKind: "GraphQl",
        fields: [
          { ...targetField, placeholder: "https://example.com/graphql" },
          { key: "introspection", label: "Introspection", type: "boolean" },
          { key: "depth_bypass", label: "Depth bypass", type: "boolean" },
        ],
        buildParams: (v) => ({
          target: str(v, "target")!,
          introspection: bool(v, "introspection"),
          depth_bypass: bool(v, "depth_bypass"),
        }),
      },
    ],
  },
  {
    id: "oauth",
    title: "OAuth",
    category: "Assessment",
    description: "OAuth/OIDC security tests.",
    variants: [
      {
        id: "oauth",
        label: "OAuth test",
        capability: "oauth",
        taskKind: "OAuth",
        fields: [
          { ...targetField, placeholder: "https://example.com/oauth" },
          { key: "redirect_test", label: "Redirect test", type: "boolean" },
          { key: "scope_test", label: "Scope test", type: "boolean" },
        ],
        buildParams: (v) => ({
          target: str(v, "target")!,
          redirect_test: bool(v, "redirect_test"),
          scope_test: bool(v, "scope_test"),
        }),
      },
    ],
  },
  {
    id: "auth",
    title: "Auth Test",
    category: "Assessment",
    description: "Authentication control validation (defense-lab only).",
    variants: [
      {
        id: "auth-test",
        label: "Auth test",
        capability: "auth-test",
        taskKind: "AuthTest",
        fields: [
          { ...targetField, placeholder: "https://example.com/login" },
          { key: "username", label: "Username", type: "string" },
          { key: "max_attempts", label: "Max attempts", type: "number" },
        ],
        buildParams: (v) => ({
          target: str(v, "target")!,
          username: str(v, "username"),
          max_attempts: num(v, "max_attempts"),
        }),
      },
    ],
  },
  {
    id: "nse",
    title: "NSE",
    category: "Assessment",
    description: "Run Nmap Scripting Engine scripts.",
    compileFeature: "nse",
    variants: [
      {
        id: "nse",
        label: "NSE script",
        capability: "nse",
        taskKind: "Nse",
        fields: [
          targetField,
          { key: "script", label: "Script", type: "string", required: true },
          { key: "args", label: "Arguments", type: "string" },
        ],
        buildParams: (v) => ({
          target: str(v, "target")!,
          script: str(v, "script")!,
          args: str(v, "args"),
        }),
      },
    ],
  },
  {
    id: "hunt",
    title: "Hunt",
    category: "Assessment",
    description: "Vulnerability hunting and business-logic flaws.",
    compileFeature: "advanced-hunting",
    variants: [
      {
        id: "hunt",
        label: "Hunt",
        capability: "hunt",
        taskKind: "Hunt",
        fields: [
          targetField,
          { key: "hunt_type", label: "Hunt type", type: "string" },
        ],
        buildParams: (v) => ({
          target: str(v, "target")!,
          hunt_type: str(v, "hunt_type"),
        }),
      },
    ],
  },
  {
    id: "browser",
    title: "Browser",
    category: "Assessment",
    description: "Headless browser security checks.",
    compileFeature: "headless-browser",
    variants: [
      {
        id: "browser",
        label: "Browser scan",
        capability: "browser",
        taskKind: "Browser",
        fields: [
          { ...targetField, placeholder: "https://example.com" },
          { key: "headless", label: "Headless", type: "boolean" },
        ],
        buildParams: (v) => ({
          target: str(v, "target")!,
          headless: bool(v, "headless"),
        }),
      },
    ],
  },
  {
    id: "compliance",
    title: "Compliance",
    category: "Reporting",
    description: "Compliance framework checks.",
    compileFeature: "compliance",
    variants: [
      {
        id: "compliance",
        label: "Compliance scan",
        capability: "compliance",
        taskKind: "Compliance",
        fields: [
          targetField,
          { key: "framework", label: "Framework", type: "string", placeholder: "owasp" },
        ],
        buildParams: (v) => ({
          target: str(v, "target")!,
          framework: str(v, "framework"),
        }),
      },
    ],
  },
  {
    id: "vuln",
    title: "Vuln",
    category: "Workflow",
    description: "Vulnerability prioritization.",
    compileFeature: "vuln-management",
    variants: [
      {
        id: "vuln",
        label: "Vuln analysis",
        capability: "vuln",
        taskKind: "Vuln",
        fields: [
          targetField,
          { key: "vuln_type", label: "Type", type: "string" },
        ],
        buildParams: (v) => ({
          target: str(v, "target")!,
          vuln_type: str(v, "vuln_type"),
        }),
      },
    ],
  },
  {
    id: "db_pentest",
    title: "Db Pentest",
    category: "Assessment",
    description: "Direct database security testing (defense-lab).",
    compileFeature: "db-pentest",
    variants: [
      {
        id: "db-pentest",
        label: "Database pentest",
        capability: "db-pentest",
        taskKind: "DbPentest",
        fields: [
          { ...targetField, label: "Target (host)" },
          {
            key: "db_type",
            label: "Database type",
            type: "select",
            required: true,
            options: [
              { value: "postgres", label: "PostgreSQL" },
              { value: "mysql", label: "MySQL" },
              { value: "mssql", label: "MSSQL" },
            ],
          },
          { key: "port", label: "Port", type: "number" },
        ],
        buildParams: (v) => ({
          target: str(v, "target")!,
          db_type: str(v, "db_type") ?? "postgres",
          port: num(v, "port"),
        }),
      },
    ],
  },
  {
    id: "resume",
    title: "Resume",
    category: "History",
    description: "Resume a saved pipeline checkpoint from a session file.",
    variants: [
      {
        id: "resume",
        label: "Resume checkpoint",
        capability: "resume",
        taskKind: "Resume",
        fields: [
          {
            key: "session_path",
            label: "Session file path",
            type: "string",
            required: true,
            placeholder: "/path/to/checkpoint.session.json",
          },
        ],
        buildParams: (v) => ({
          session_path: str(v, "session_path")!,
        }),
      },
    ],
  },
  {
    id: "report",
    title: "Report",
    category: "Reporting",
    description: "Convert scans, diff trends, and schedule reports (engine-local).",
    variants: [],
  },
  {
    id: "cluster",
    title: "Cluster",
    category: "Configuration",
    description: "Distributed worker/coordinator commands (CLI-operated).",
    variants: [],
  },
  {
    id: "proxy",
    title: "Proxy",
    category: "Traffic",
    description: "Manage outbound proxy pools and health checks (engine-local).",
    variants: [],
  },
  {
    id: "storage",
    title: "Storage",
    category: "Workflow",
    description: "Findings database integration.",
    compileFeature: "database",
    variants: [
      {
        id: "storage",
        label: "Storage query",
        capability: "storage",
        taskKind: "Storage",
        fields: [
          {
            key: "mode",
            label: "Mode",
            type: "select",
            required: true,
            options: [
              { value: "connect", label: "Connect" },
              { value: "list_scans", label: "List scans" },
              { value: "list_findings", label: "List findings" },
              { value: "search_cve", label: "Search by CVE" },
            ],
          },
          { key: "host", label: "Host", type: "string", placeholder: "localhost" },
          { key: "port", label: "Port", type: "number", defaultValue: 5432 },
          { key: "database", label: "Database", type: "string" },
          { key: "username", label: "Username", type: "string" },
          {
            key: "password_env",
            label: "Password env var",
            type: "string",
            defaultValue: "EGSEC_STORAGE_PASSWORD",
            help: "Password is read from this environment variable on the daemon host.",
          },
          { key: "scan_id", label: "Scan ID (list findings)", type: "string" },
          { key: "cve_id", label: "CVE ID (search)", type: "string" },
          { key: "severity_filter", label: "Severity filter", type: "string" },
        ],
        buildParams: (v) => {
          const mode = str(v, "mode") ?? "connect";
          const query = str(v, "scan_id") ?? str(v, "cve_id");
          return {
            storage_type: "postgres",
            host: str(v, "host"),
            port: num(v, "port"),
            database: str(v, "database"),
            username: str(v, "username"),
            password_env: str(v, "password_env"),
            mode,
            scan_id: mode === "list_findings" ? query : undefined,
            cve_id: mode === "search_cve" ? query : undefined,
            severity_filter: str(v, "severity_filter"),
          };
        },
      },
    ],
  },
  {
    id: "integrations",
    title: "Integrations",
    category: "Workflow",
    description: "Issue tracker integration (Jira, GitHub, GitLab).",
    compileFeature: "external-integrations",
    variants: [
      {
        id: "integrations",
        label: "Integration action",
        capability: "integration",
        taskKind: "Integrations",
        fields: [
          {
            key: "integration_type",
            label: "Tracker / mode",
            type: "select",
            required: true,
            options: [
              { value: "jira", label: "Jira" },
              { value: "github", label: "GitHub" },
              { value: "gitlab", label: "GitLab" },
            ],
          },
        ],
        buildParams: (v) => ({
          integration_type: str(v, "integration_type")!,
          config: null,
        }),
      },
    ],
  },
  {
    id: "workflow",
    title: "Workflow",
    category: "Workflow",
    description: "Finding lifecycle workflow report.",
    compileFeature: "finding-workflow",
    variants: [
      {
        id: "workflow",
        label: "Workflow report",
        capability: "workflow",
        taskKind: "Workflow",
        fields: [],
        buildParams: () => ({
          workflow_id: null,
          steps: null,
        }),
      },
    ],
  },
  {
    id: "history",
    title: "History",
    category: "History",
    description: "Tasks completed in this daemon session.",
    variants: [],
  },
  {
    id: "settings",
    title: "Settings",
    category: "Configuration",
    description: "Client, session, and capability posture for this GUI attach.",
    variants: [],
  },
];

const INTERFACE_SCOPED_KINDS = new Set(["Wireless", "PacketCapture"]);

export function buildTaskKind(variant: OperationVariant, values: Record<string, string | boolean | number>) {
  const params = variant.buildParams(values) as Record<string, unknown>;
  if (INTERFACE_SCOPED_KINDS.has(variant.taskKind)) {
    const iface = params.interface;
    if (typeof iface !== "string" || !iface.trim()) {
      throw new Error(
        "Interface is required — it is the enforcement scope target (lab demo: fixture with EGGSEC_ALLOW_DEMO_FIXTURE=1).",
      );
    }
    params.interface = iface.trim();
  }
  return {
    kind: variant.taskKind,
    params,
  };
}