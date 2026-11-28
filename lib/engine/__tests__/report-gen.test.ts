import { describe, it, expect } from 'vitest';
import { generateReportHtml } from '../report-gen';
import type {
  ColorToken,
  DesignTokens,
  RadiusToken,
  ShadowToken,
  TypographyLevel,
} from '../types';

//  Fixtures 

function makeColorToken(hex: string, rgba: [number, number, number, number] = [99, 91, 255, 1]): ColorToken {
  return {
    hex,
    rgba,
    frequency: 12,
    usedAs: {
      textColor: 4,
      bgColor: 8,
      borderColor: 0,
      shadowColor: 0,
      gradientColor: 0,
      iconColor: 0,
    },
    cssVariableNames: [],
    pagesCoverage: 1,
    sourcePages: [],
    confidence: 'high',
  };
}

function makeTypo(fontFamily: string, fontSize = '16px', fontWeight = '400'): TypographyLevel {
  return {
    fontFamily,
    fontSize,
    fontWeight,
    lineHeight: '1.5',
    letterSpacing: 'normal',
    textTransform: 'none',
    fontFeatureSettings: 'normal',
    frequency: 3,
    typicalTags: ['p'],
    sampleTexts: [],
    confidence: 'high',
  };
}

function makeTokens(overrides: Partial<DesignTokens> = {}): DesignTokens {
  return {
    meta: {
      sourceUrls: ['https://example.com'],
      totalPages: 1,
      extractionDate: '2026-05-13T00:00:00Z',
      framework: {
        tailwind: { detected: false, matchCount: 0, sampleClasses: [], jitDetected: false },
        uiFramework: null,
        designSystemUrl: null,
      },
      totalElements: 0,
      extractionTime: 0,
    },
    colorTokens: [makeColorToken('#635bff')],
    colorRelationships: { scales: [], contrastPairs: [] },
    typographyLevels: [makeTypo('Inter')],
    fontInfo: { fontFaces: [], loadedFonts: [], googleFontsLinks: [] },
    spacingSystem: { baseUnit: 4, scale: [], frequencyMap: {}, maxContentWidth: null, sectionSpacing: [] },
    shadowTokens: [],
    radiusTokens: [],
    components: [],
    layoutPatterns: { maxContentWidth: null, commonColumnCounts: [], sectionSpacing: [], contentAlignment: 'centered' },
    iconSystem: null,
    motionSystem: null,
    a11yTokens: {
      focusIndicator: { style: {}, consistent: false },
      contrastPairs: [],
      minTouchTarget: { width: 0, height: 0 },
      minFontSize: '',
    },
    darkMode: {
      supported: false,
      detectionMethod: 'none',
      lightVariables: [],
      darkVariables: [],
      variableDiff: [],
      darkScreenshots: null,
    },
    breakpoints: [],
    gradients: [],
    consistency: { consistent: [], inconsistent: [] },
    cssVariables: [],
    ...overrides,
  };
}

const PAYLOADS = {
  cssBreakout: '8px;}body{background:url(//evil)',
  attrBreakout: '"><script>alert(1)</script>',
  quoteBreakout: "Evil';}body{background:url(//evil);'",
  styleClose: '</style><img src=x onerror=alert(1)>',
  important: '8px !important',
};

// Token values legitimately reappear as visible text, so these assertions target structural
// breakout — a new rule set, a new tag, a closed attribute — not payload characters per se.
const styleAttrs = (html: string) => [...html.matchAll(/\bstyle="([^"]*)"/g)].map((m) => m[1]);
const styleBlock = (html: string) => html.match(/<style>([\s\S]*?)<\/style>/)?.[1] ?? '';
const cssRegions = (html: string) => [...styleAttrs(html), styleBlock(html)];

const render = (overrides: Partial<DesignTokens> = {}) => generateReportHtml(makeTokens(overrides), null, null, null);

//  Tests 

describe('generateReportHtml — token interpolation escaping', () => {
  it('keeps color tokens inside style attributes and the :root block', () => {
    const html = render({ colorTokens: [makeColorToken(PAYLOADS.cssBreakout)] });

    expect(html.match(/<\/style>/g)?.length).toBe(1);
    expect(styleBlock(html).match(/(?:^|\n)\s*body\s*\{/g)?.length).toBe(1);
    for (const css of cssRegions(html)) {
      expect(css).not.toContain(';}');
      expect(css).not.toContain('url(');
      expect(css).not.toContain('"');
    }
    // The value still reaches the swatch as inert text, HTML-escaped.
    expect(html).toContain('8pxbodybackground://evil)');
  });

  it('keeps typography values inside their single-quoted font-family string', () => {
    const html = render({
      typographyLevels: [
        makeTypo(PAYLOADS.quoteBreakout, PAYLOADS.cssBreakout, PAYLOADS.attrBreakout),
      ],
    });

    // The emitted font-family is always wrapped in literal single quotes followed by a
    // declaration semicolon, so assert on the captured value instead of the surrounding text.
    const families = [...html.matchAll(/font-family:'([^']*)'/g)].map((m) => m[1]);
    expect(families.length).toBeGreaterThan(0);
    for (const family of families) {
      expect(family).not.toMatch(/[';{}\u0000-\u001f]|url\(|expression\(/i);
    }
    expect(html).toContain("font-family:'Evilbodybackground://evil)',system-ui");
    expect(html).not.toContain('<script>');
  });

  it('strips </style> and !important from shadow and radius declarations', () => {
    const html = render({
      shadowTokens: [{ value: `${PAYLOADS.styleClose}${PAYLOADS.important}`, frequency: 4, type: 'elevation' } as ShadowToken],
      radiusTokens: [{ value: PAYLOADS.styleClose, frequency: 5, typicalElements: [] } as RadiusToken],
    });

    expect(html.match(/<\/style>/g)?.length).toBe(1);
    expect(html).not.toContain('<img');
    expect(html).not.toContain('!important');
    for (const css of cssRegions(html)) {
      expect(css).not.toContain('<');
      expect(css).not.toContain('!important');
    }
  });

  it('cannot close the Google Fonts note comment early', () => {
    const benign = render().match(/-->/g)?.length ?? 0;
    const html = render({ typographyLevels: [makeTypo('Inter-->x'), makeTypo('Other-->y')] });

    expect(html.match(/-->/g)?.length).toBe(benign);
    expect(html).toContain('--&gt;');
  });

  it('leaves benign tokens intact', () => {
    const html = render({
      colorTokens: [makeColorToken('#635bff')],
      typographyLevels: [makeTypo('Inter', '16px', '400')],
      radiusTokens: [{ value: '12px', frequency: 5, typicalElements: [] } as RadiusToken],
    });

    expect(html).toContain('--primary: #635bff');
    expect(html).toContain('background:#635bff;color:#fff');
    expect(html).toContain("font-family:'Inter',system-ui;font-size:min(16px,2rem);font-weight:400");
    expect(html).toContain('border-radius:12px');
  });
});
