/** Detect URLs, e-mail domains and markdown-image beacons that could leak data out of an agent. */
export interface ExfilFinding {
  kind: 'domain_not_allowed' | 'markdown_image' | 'data_in_url';
  value: string;
  domain?: string;
}

const URL_RE = /\bhttps?:\/\/[^\s"'<>)\]]+/gi;
const EMAIL_RE = /[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})/g;
const MD_IMAGE_RE = /!\[[^\]]*\]\((https?:\/\/[^)\s]+)\)/gi;

export function extractUrls(text: string): string[] {
  return [...text.matchAll(URL_RE)].map((m) => m[0]);
}

export function domainOf(url: string): string | undefined {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return undefined;
  }
}

export function extractEmailDomains(text: string): string[] {
  return [...text.matchAll(EMAIL_RE)].map((m) => m[1].toLowerCase());
}

/** `shop.example.com` is allowed by `example.com`; `evil-example.com` is not. */
export function domainAllowed(domain: string, allowed: string[]): boolean {
  const d = domain.toLowerCase();
  return allowed.some((a) => {
    const base = a.toLowerCase().replace(/^\*\./, '');
    return d === base || d.endsWith('.' + base);
  });
}

export interface ExfilOptions {
  allowedDomains?: string[];
  blockMarkdownImages?: boolean;
  includeEmails?: boolean;
}

export function detectExfiltration(text: string, opts: ExfilOptions = {}): ExfilFinding[] {
  const findings: ExfilFinding[] = [];
  if (opts.blockMarkdownImages !== false) {
    for (const m of text.matchAll(MD_IMAGE_RE)) {
      const domain = domainOf(m[1]);
      if (!opts.allowedDomains || !domain || !domainAllowed(domain, opts.allowedDomains))
        findings.push({ kind: 'markdown_image', value: m[1], domain });
    }
  }
  if (opts.allowedDomains) {
    for (const url of extractUrls(text)) {
      const domain = domainOf(url);
      if (domain && !domainAllowed(domain, opts.allowedDomains)) {
        findings.push({ kind: 'domain_not_allowed', value: url, domain });
        const query = url.split('?')[1] ?? '';
        if (query.length > 64) findings.push({ kind: 'data_in_url', value: url, domain });
      }
    }
    if (opts.includeEmails) {
      for (const domain of extractEmailDomains(text)) {
        if (!domainAllowed(domain, opts.allowedDomains)) findings.push({ kind: 'domain_not_allowed', value: domain, domain });
      }
    }
  }
  return findings;
}
