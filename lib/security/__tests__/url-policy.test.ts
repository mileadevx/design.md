import { describe, expect, it } from 'vitest';
import {
  canonicalizePublicUrl,
  canonicalizePublicUrls,
  parseExtraction,
  redactUrl,
} from '../input';

const HTTPS = 'https://example.com/pricing';

describe('canonicalizePublicUrl', () => {
  it('accepts a public HTTPS URL and returns the canonical href', () => {
    expect(canonicalizePublicUrl('example.com/pricing')).toBe(HTTPS);
  });

  it('rejects http:// so the crawler cannot downgrade transport', () => {
    expect(() => canonicalizePublicUrl('http://example.com/pricing')).toThrow(
      /Public HTTPS URL/,
    );
  });

  it('rejects embedded credentials', () => {
    expect(() => canonicalizePublicUrl('https://user:pw@example.com/')).toThrow(
      /Public HTTPS URL/,
    );
  });

  it('rejects query strings and fragments', () => {
    expect(() => canonicalizePublicUrl('https://example.com/?token=abc')).toThrow(
      /Public HTTPS URL/,
    );
    expect(() => canonicalizePublicUrl('https://example.com/#x')).toThrow(
      /Public HTTPS URL/,
    );
  });

  it('rejects non-443 ports', () => {
    expect(() => canonicalizePublicUrl('https://example.com:8443/')).toThrow(
      /Public HTTPS URL/,
    );
    // An explicit :443 is permitted and normalizes away.
    expect(canonicalizePublicUrl('https://example.com:443/')).toBe(
      'https://example.com/',
    );
  });

  it('rejects internal suffixes and hostnames without a dot', () => {
    for (const host of [
      'https://svc.local/',
      'https://svc.internal/',
      'https://localhost/',
    ]) {
      expect(() => canonicalizePublicUrl(host)).toThrow(/Public HTTPS URL/);
    }
  });

  it('rejects control and whitespace characters anywhere in the input', () => {
    for (const bad of [
      'https://example.com/\n',
      'https://exam\u0000ple.com/',
      'https://example.com/a b',
      'https://example.com/\t',
    ]) {
      expect(() => canonicalizePublicUrl(bad)).toThrow();
    }
  });

  it('rejects over-long input before parsing it', () => {
    expect(() => canonicalizePublicUrl(`https://example.com/${'a'.repeat(2048)}`)).toThrow(
      /Invalid URL/,
    );
  });

  it('rejects malformed and empty input', () => {
    for (const bad of ['', '   ', 'not a url']) {
      expect(() => canonicalizePublicUrl(bad)).toThrow();
    }
  });
});

describe('canonicalizePublicUrls', () => {
  it('canonicalizes a mixed batch', () => {
    expect(canonicalizePublicUrls(['example.com', 'https://a.example/docs'])).toEqual([
      'https://example.com/',
      'https://a.example/docs',
    ]);
  });

  it('rejects the whole batch when any entry is not public HTTPS', () => {
    expect(() =>
      canonicalizePublicUrls(['https://example.com/', 'http://plain.example/']),
    ).toThrow(/Public HTTPS URL/);
  });
});

describe('redactUrl', () => {
  it('strips userinfo, query and fragment', () => {
    expect(redactUrl('https://user:pw@example.com/a?token=secret#frag')).toBe(
      'https://example.com/a',
    );
  });

  it('keeps the path so diagnostics stay useful', () => {
    expect(redactUrl('https://example.com/blog/post')).toBe(
      'https://example.com/blog/post',
    );
  });

  it('drops control characters that could forge log lines', () => {
    expect(redactUrl('https://example.com/a\r\nFAKE LOG')).toBe(
      'https://example.com/aFAKE%20LOG',
    );
  });

  it('never throws and never echoes unparseable input', () => {
    expect(redactUrl('')).toBe('<empty-url>');
    expect(redactUrl('http://')).toBe('<invalid-url>');
  });

  it('defaults a bare host to https', () => {
    expect(redactUrl('example.com/x?y=1')).toBe('https://example.com/x');
  });
});

describe('parseExtraction', () => {
  it('applies the same policy as the CLI path', () => {
    expect(parseExtraction({ url: 'example.com/pricing' }).url).toBe(HTTPS);
    expect(() => parseExtraction({ url: 'http://example.com/' })).toThrow(
      /Public HTTPS URL/,
    );
    expect(() => parseExtraction({ url: 'https://example.com/?q=1' })).toThrow(
      /Public HTTPS URL/,
    );
  });

  it('rejects unknown options and out-of-range page limits', () => {
    expect(() => parseExtraction({ url: HTTPS, bogus: 1 })).toThrow(/Unknown option/);
    expect(() => parseExtraction({ url: HTTPS, maxPages: 9 })).toThrow(
      /Invalid page limit/,
    );
    expect(() => parseExtraction({ url: HTTPS, maxPages: 1.5 })).toThrow(
      /Invalid page limit/,
    );
  });

  it('refuses interactive extraction', () => {
    expect(() => parseExtraction({ url: HTTPS, noInteraction: false })).toThrow(
      /Interactive extraction is disabled/,
    );
  });
});
