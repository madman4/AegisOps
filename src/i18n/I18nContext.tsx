import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { translateZhToEn } from './translations';

export type AppLang = 'zh' | 'en';

interface I18nContextValue {
  lang: AppLang;
  setLang: (lang: AppLang) => void;
  toggleLang: () => void;
  t: (zhText: string, enFallback?: string) => string;
}

const I18nContext = createContext<I18nContextValue>({
  lang: 'zh',
  setLang: () => {},
  toggleLang: () => {},
  t: (zhText) => zhText,
});

const STORAGE_KEY = 'vulnlens_lang';

// Keep original Chinese text & attribute values per DOM node so switching back to 'zh' is 100% lossless
const originalTextMap = new WeakMap<Text, string>();
const originalAttrMap = new WeakMap<Element, Record<string, string>>();

const SKIP_TAGS = new Set(['SCRIPT', 'STYLE', 'CODE', 'PRE', 'TEXTAREA', 'NOSCRIPT']);
const TRANSLATABLE_ATTRS = ['placeholder', 'title', 'aria-label'];

function shouldSkipElement(el: Element | null): boolean {
  let curr: Element | null = el;
  while (curr) {
    if (SKIP_TAGS.has(curr.tagName)) return true;
    if (curr.getAttribute('data-no-i18n') === 'true') return true;
    curr = curr.parentElement;
  }
  return false;
}

function applyLangToNode(node: Node, lang: AppLang) {
  if (node.nodeType === Node.TEXT_NODE) {
    const textNode = node as Text;
    if (shouldSkipElement(textNode.parentElement)) return;
    const current = textNode.nodeValue || '';
    if (!current.trim()) return;

    if (lang === 'en') {
      if (!originalTextMap.has(textNode)) {
        originalTextMap.set(textNode, current);
      } else {
        // If React updated this text node with new Chinese text, refresh its stored original
        if (/[\u4e00-\u9fff]/.test(current)) {
          originalTextMap.set(textNode, current);
        }
      }
      const src = originalTextMap.get(textNode) || current;
      const translated = translateZhToEn(src);
      if (translated !== current) {
        textNode.nodeValue = translated;
      }
    } else {
      const orig = originalTextMap.get(textNode);
      if (orig !== undefined && orig !== current) {
        textNode.nodeValue = orig;
      }
    }
    return;
  }

  if (node.nodeType === Node.ELEMENT_NODE) {
    const el = node as Element;
    if (SKIP_TAGS.has(el.tagName) || el.getAttribute('data-no-i18n') === 'true') {
      // Still translate placeholder on textarea if present
      if (el.tagName === 'TEXTAREA') {
        applyAttrsToElement(el, lang);
      }
      return;
    }
    applyAttrsToElement(el, lang);
    for (let i = 0; i < el.childNodes.length; i++) {
      applyLangToNode(el.childNodes[i], lang);
    }
  }
}

function applyAttrsToElement(el: Element, lang: AppLang) {
  for (const attr of TRANSLATABLE_ATTRS) {
    const val = el.getAttribute(attr);
    if (!val) continue;
    let store = originalAttrMap.get(el);
    if (lang === 'en') {
      if (!store) {
        store = {};
        originalAttrMap.set(el, store);
      }
      if (!store[attr] || /[\u4e00-\u9fff]/.test(val)) {
        store[attr] = val;
      }
      const translated = translateZhToEn(store[attr]);
      if (translated !== val) {
        el.setAttribute(attr, translated);
      }
    } else if (store && store[attr] !== undefined && store[attr] !== val) {
      el.setAttribute(attr, store[attr]);
    }
  }
}

export const I18nProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [lang, setLangState] = useState<AppLang>(() => {
    try {
      const saved = localStorage.getItem(STORAGE_KEY);
      if (saved === 'en' || saved === 'zh') return saved;
    } catch {
      // ignore storage errors
    }
    return 'zh';
  });

  const setLang = useCallback((next: AppLang) => {
    setLangState(next);
    try {
      localStorage.setItem(STORAGE_KEY, next);
    } catch {
      // ignore
    }
  }, []);

  const toggleLang = useCallback(() => {
    setLang(lang === 'zh' ? 'en' : 'zh');
  }, [lang, setLang]);

  const t = useCallback(
    (zhText: string, enFallback?: string) => {
      if (lang === 'zh') return zhText;
      return enFallback ?? translateZhToEn(zhText);
    },
    [lang]
  );

  useEffect(() => {
    document.documentElement.lang = lang === 'en' ? 'en' : 'zh-CN';
    document.title =
      lang === 'en'
        ? 'AegisOps — Enterprise SecOps, Attack Surface & SOAR Platform'
        : 'AegisOps — 基于风险驱动的安全运营平台';

    const root = document.getElementById('root') || document.body;
    applyLangToNode(root, lang);

    if (lang !== 'en') return;

    let scheduled = false;
    const pending = new Set<Node>();

    const flush = () => {
      scheduled = false;
      pending.forEach((n) => applyLangToNode(n, 'en'));
      pending.clear();
    };

    const observer = new MutationObserver((mutations) => {
      for (const m of mutations) {
        if (m.type === 'characterData') {
          pending.add(m.target);
        } else if (m.type === 'attributes') {
          pending.add(m.target);
        } else if (m.type === 'childList') {
          m.addedNodes.forEach((n) => pending.add(n));
        }
      }
      if (!scheduled && pending.size > 0) {
        scheduled = true;
        requestAnimationFrame(flush);
      }
    });

    observer.observe(root, {
      childList: true,
      subtree: true,
      characterData: true,
      attributes: true,
      attributeFilter: TRANSLATABLE_ATTRS,
    });

    return () => observer.disconnect();
  }, [lang]);

  return (
    <I18nContext.Provider value={{ lang, setLang, toggleLang, t }}>
      {children}
    </I18nContext.Provider>
  );
};

export function useI18n() {
  return useContext(I18nContext);
}
