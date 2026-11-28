import { describe, it, expect } from 'vitest';
import { generatePreviewHtml } from '../preview-gen';
import type {
  ColorToken,
  DesignTokens,
  RadiusToken,
  ShadowToken,
  TypographyLevel,
} from '../types';

//  Fixtures 

function makeColorToken(hex: string): ColorToken {
  return {
    hex,
    rgba: [0, 0, 0, 1],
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

function makeTypo(fontFamily: string, fontSize: string, fontWeight: string): TypographyLevel {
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
    typographyLevels: [makeTypo('Inter', '16px', '400')],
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
  styleClose: '</style><img src=x onerror=alert(1)>',
  important: '8px !important',
};

// A token value may legitimately reappear as visible text (hex labels, meta rows), so these
// assertions target structural breakout — a new rule set, a new tag, a closed attribute —
// rather than the mere presence of payload characters somewhere in the document.
const styleAttrs = (html: string) => [...html.matchAll(/\bstyle="([^"]*)"/g)].map((m) => m[1]);
const styleBlock = (html: string) => html.match(/<style>([\s\S]*?)<\/style>/)?.[1] ?? '';
const cssRegions = (html: string) => [...styleAttrs(html), styleBlock(html)];

//  Tests 

describe('generatePreviewHtml — token interpolation escaping', () => {
  it('keeps colors and radii from breaking out of style attributes or <style> blocks', () => {
    const html = generatePreviewHtml(
      makeTokens({
        colorTokens: [makeColorToken(PAYLOADS.cssBreakout)],
        radiusTokens: [{ value: PAYLOADS.cssBreakout, frequency: 5, typicalElements: [] } as RadiusToken],
      }),
    );

    // No injected rule set: the sheet still declares `body` exactly once, the real block.
    expect(styleBlock(html).match(/(?:^|\n)\s*body\s*\{/g)?.length).toBe(1);
    for (const css of cssRegions(html)) {
      expect(css).not.toContain(';}');
      expect(css).not.toContain('url(');
      expect(css).not.toContain('onerror=');
    }
  });

  it('escapes typography values in inline styles and in text nodes', () => {
    const html = generatePreviewHtml(
      makeTokens({
        typographyLevels: [makeTypo(PAYLOADS.attrBreakout, PAYLOADS.attrBreakout, PAYLOADS.attrBreakout)],
      }),
    );

    expect(html).not.toContain('<script>');
    expect(html).not.toContain('"><script');
    expect(html).toContain('&lt;script&gt;');
  });

  it('strips </style> and !important from shadow values', () => {
    const html = generatePreviewHtml(
      makeTokens({
        shadowTokens: [{ value: `${PAYLOADS.styleClose}${PAYLOADS.important}`, frequency: 4, type: 'elevation' } as ShadowToken],
      }),
    );

    expect(html.match(/<\/style>/g)?.length).toBe(1);
    expect(html).not.toContain('<img');
    expect(html).not.toContain('!important');
    for (const css of cssRegions(html)) {
      expect(css).not.toContain('</style>');
      expect(css).not.toContain('!important');
      expect(css).not.toContain('<');
    }
  });

  it('leaves benign tokens intact', () => {
    const html = generatePreviewHtml(
      makeTokens({
        colorTokens: [makeColorToken('#635bff')],
        typographyLevels: [makeTypo('Inter', '16px', '400')],
      }),
    );

    expect(html).toContain('background:#635bff');
    expect(html).toContain("font-family:'Inter'");
    expect(html).toContain('font-size:16px');
  });
});
