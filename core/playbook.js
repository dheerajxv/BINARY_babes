/**
 * Autonomous Remediation Playbook Generator for Perimeter
 * Generates drop-in, copy-paste configuration snippets for NGINX, Cloudflare DNS, Apache, Caddy, and Terraform.
 */

export function generateRemediationPlaybook(report) {
  if (!report) return {};

  const domain = report.domain || 'example.com';
  const missingHeaders = report.raw?.headers?.missing || [];
  const emailAuth = report.raw?.email_auth || {};
  const staleSubdomains = report.raw?.subdomains?.stale || 0;

  // 1. Cloudflare / Standard DNS Records (SPF + DMARC)
  const dnsTxtRecords = [];
  if (!emailAuth.spf_present || emailAuth.spf?.policy === 'insecure_allow_all') {
    dnsTxtRecords.push({
      name: domain,
      type: 'TXT',
      content: 'v=spf1 include:_spf.google.com ~all',
      comment: 'SPF Record - Authorizes legitimate mail servers and soft-fails others'
    });
  }

  if (!emailAuth.dmarc_present || emailAuth.dmarc_policy === 'none') {
    dnsTxtRecords.push({
      name: `_dmarc.${domain}`,
      type: 'TXT',
      content: `v=DMARC1; p=reject; sp=reject; rua=mailto:dmarc-reports@${domain}; pct=100; aspf=r;`,
      comment: 'DMARC Policy - Enforces strict rejection of unauthorized spoofed emails'
    });
  }

  // 2. NGINX Configuration Snippet
  let nginxHeadersBlock = `server {
    server_name ${domain} www.${domain};

    # ====================================================================
    # PERIMETER AUTO-GENERATED SECURITY HEADERS FOR ${domain.toUpperCase()}
    # ====================================================================
    
    # 1. Enforce HTTPS Strict Transport Security (HSTS) - 2 Years with Subdomains & Preload
    add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;

    # 2. Strict Content Security Policy (CSP) - Guards against XSS & Script Injections
    add_header Content-Security-Policy "default-src 'self'; script-src 'self' https:; style-src 'self' 'unsafe-inline' https:; img-src 'self' data: https:; font-src 'self' data: https:; object-src 'none'; base-uri 'self'; frame-ancestors 'none';" always;

    # 3. Guard against Clickjacking
    add_header X-Frame-Options "DENY" always;

    # 4. Prevent MIME-Type Sniffing
    add_header X-Content-Type-Options "nosniff" always;

    # 5. Referrer Policy & Permissions Control
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;
    add_header Permissions-Policy "camera=(), microphone=(), geolocation=(), payment=()" always;

    # SSL TLS Settings
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers on;
}`;

  // 3. Apache .htaccess Snippet
  let apacheHeadersBlock = `<IfModule mod_headers.c>
    # Perimeter Security Headers for ${domain}
    Header always set Strict-Transport-Security "max-age=63072000; includeSubDomains; preload"
    Header always set Content-Security-Policy "default-src 'self'; script-src 'self' https:; object-src 'none';"
    Header always set X-Frame-Options "DENY"
    Header always set X-Content-Type-Options "nosniff"
    Header always set Referrer-Policy "strict-origin-when-cross-origin"
    Header always set Permissions-Policy "camera=(), microphone=(), geolocation=()"
</IfModule>`;

  // 4. Caddyfile Snippet
  let caddyfileBlock = `${domain} {
    header {
        # Strict Transport Security
        Strict-Transport-Security "max-age=63072000; includeSubDomains; preload"
        # Content Security Policy
        Content-Security-Policy "default-src 'self'; script-src 'self' https:;"
        # Anti-Clickjacking & No-Sniff
        X-Frame-Options "DENY"
        X-Content-Type-Options "nosniff"
        Referrer-Policy "strict-origin-when-cross-origin"
    }
}`;

  // 5. Terraform AWS Route53 Snippet
  let terraformBlock = `# Perimeter Auto-Remediation Terraform Block for ${domain}
resource "aws_route53_record" "dmarc" {
  zone_id = var.route53_zone_id
  name    = "_dmarc.${domain}"
  type    = "TXT"
  ttl     = "300"
  records = ["v=DMARC1; p=reject; rua=mailto:dmarc-reports@${domain};"]
}

resource "aws_route53_record" "spf" {
  zone_id = var.route53_zone_id
  name    = "${domain}"
  type    = "TXT"
  ttl     = "300"
  records = ["v=spf1 include:_spf.google.com ~all"]
}`;

  // 6. Subdomain Takeover / Shadow Asset Cleanup Guidance
  let shadowAssetCleanup = staleSubdomains > 0 
    ? `# Decommission Stale / Dangling Subdomains for ${domain}
# Step 1: Query registrar/DNS for unresolving subdomains with active certificates
# Step 2: Delete unlinked CNAME records pointing to orphaned S3 / GitHub Pages / Heroku instances
# Step 3: Revoke unused TLS certificates formally via your Certificate Authority`
    : `# No shadow assets detected for ${domain}`;

  return {
    domain,
    generated_at: new Date().toISOString(),
    playbooks: {
      dns_txt_records: dnsTxtRecords,
      nginx: nginxHeadersBlock,
      apache: apacheHeadersBlock,
      caddy: caddyfileBlock,
      terraform: terraformBlock,
      shadow_asset_cleanup: shadowAssetCleanup
    }
  };
}
