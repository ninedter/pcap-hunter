import path from "node:path";
import { fileURLToPath } from "node:url";
import { createServer } from "vite";

const UI_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");

class MiniEvent {
  constructor(type, init = {}) {
    this.type = type;
    this.bubbles = init.bubbles ?? true;
    this.cancelable = init.cancelable ?? true;
    this.key = init.key ?? "";
    this.code = init.code ?? "";
    this.defaultPrevented = false;
    this.propagationStopped = false;
    this.target = null;
    this.currentTarget = null;
    this.eventPhase = 0;
  }

  preventDefault() {
    if (this.cancelable) this.defaultPrevented = true;
  }

  stopPropagation() {
    this.propagationStopped = true;
  }

  stopImmediatePropagation() {
    this.propagationStopped = true;
  }
}

class MiniNode {
  constructor(nodeType, nodeName, ownerDocument) {
    this.nodeType = nodeType;
    this.nodeName = nodeName;
    this.ownerDocument = ownerDocument;
    this.parentNode = null;
    this.childNodes = [];
    this._listeners = new Map();
  }

  get parentElement() {
    return this.parentNode && this.parentNode.nodeType === 1 ? this.parentNode : null;
  }

  get firstChild() {
    return this.childNodes[0] || null;
  }

  get lastChild() {
    return this.childNodes[this.childNodes.length - 1] || null;
  }

  get nextSibling() {
    if (!this.parentNode) return null;
    const idx = this.parentNode.childNodes.indexOf(this);
    return idx >= 0 ? this.parentNode.childNodes[idx + 1] || null : null;
  }

  get previousSibling() {
    if (!this.parentNode) return null;
    const idx = this.parentNode.childNodes.indexOf(this);
    return idx > 0 ? this.parentNode.childNodes[idx - 1] || null : null;
  }

  contains(other) {
    let cur = other;
    while (cur) {
      if (cur === this) return true;
      cur = cur.parentNode;
    }
    return false;
  }

  appendChild(child) {
    return this.insertBefore(child, null);
  }

  insertBefore(child, refNode) {
    if (child.nodeType === 11) {
      for (const grand of [...child.childNodes]) this.insertBefore(grand, refNode);
      return child;
    }
    if (child.parentNode) child.parentNode.removeChild(child);
    child.parentNode = this;
    if (!refNode) {
      this.childNodes.push(child);
    } else {
      const idx = this.childNodes.indexOf(refNode);
      if (idx === -1) this.childNodes.push(child);
      else this.childNodes.splice(idx, 0, child);
    }
    return child;
  }

  removeChild(child) {
    const idx = this.childNodes.indexOf(child);
    if (idx !== -1) {
      this.childNodes.splice(idx, 1);
      child.parentNode = null;
    }
    return child;
  }

  addEventListener(type, listener, options) {
    const capture = typeof options === "boolean" ? options : Boolean(options?.capture);
    const list = this._listeners.get(type) || [];
    if (!list.some((item) => item.listener === listener && item.capture === capture)) {
      list.push({ listener, capture });
      this._listeners.set(type, list);
    }
  }

  removeEventListener(type, listener, options) {
    const capture = typeof options === "boolean" ? options : Boolean(options?.capture);
    const list = this._listeners.get(type);
    if (!list) return;
    this._listeners.set(type, list.filter((item) => !(item.listener === listener && item.capture === capture)));
  }

  dispatchEvent(event) {
    if (!event.target) event.target = this;
    const path = [];
    let cur = this;
    while (cur) {
      path.push(cur);
      cur = cur.parentNode;
    }
    const win = this.ownerDocument?.defaultView || (this.defaultView ?? null);
    if (win) path.push(win);

    // Capture phase
    event.eventPhase = 1;
    for (let i = path.length - 1; i >= 0; i -= 1) {
      if (event.propagationStopped) break;
      const node = path[i];
      event.currentTarget = node;
      for (const entry of [...(node._listeners?.get(event.type) || [])]) {
        if (entry.capture) entry.listener.call(node, event);
      }
    }

    // Bubble / target phase
    for (let i = 0; i < path.length; i += 1) {
      if (event.propagationStopped) break;
      if (i > 0 && !event.bubbles) break;
      const node = path[i];
      event.eventPhase = i === 0 ? 2 : 3;
      event.currentTarget = node;
      for (const entry of [...(node._listeners?.get(event.type) || [])]) {
        if (!entry.capture) entry.listener.call(node, event);
      }
    }

    return !event.defaultPrevented;
  }
}

class MiniText extends MiniNode {
  constructor(data, ownerDocument) {
    super(3, "#text", ownerDocument);
    this.data = String(data);
  }

  get nodeValue() {
    return this.data;
  }

  set nodeValue(val) {
    this.data = String(val);
  }

  get textContent() {
    return this.data;
  }

  set textContent(val) {
    this.data = String(val);
  }
}

class MiniComment extends MiniNode {
  constructor(data, ownerDocument) {
    super(8, "#comment", ownerDocument);
    this.data = String(data);
  }

  get nodeValue() {
    return this.data;
  }

  set nodeValue(val) {
    this.data = String(val);
  }
}

function matchesSimpleSelector(el, selector) {
  if (el.nodeType !== 1) return false;
  if (selector.startsWith("#")) return el.id === selector.slice(1);
  if (selector.startsWith(".")) return (el.className || "").split(/\s+/).includes(selector.slice(1));
  const attrMatch = selector.match(/^([a-z0-9]*)?\[([^=\]]+)(?:="([^"]*)")?\]$/i);
  if (attrMatch) {
    const [, tag, attr, expected] = attrMatch;
    if (tag && el.tagName.toLowerCase() !== tag.toLowerCase()) return false;
    if (expected === undefined) return el.hasAttribute(attr);
    return el.getAttribute(attr) === expected;
  }
  return el.tagName.toLowerCase() === selector.toLowerCase();
}

class MiniElement extends MiniNode {
  constructor(tagName, ownerDocument) {
    super(1, tagName.toUpperCase(), ownerDocument);
    this.tagName = tagName.toUpperCase();
    this.namespaceURI = "http://www.w3.org/1999/xhtml";
    this._attrs = new Map();
    this.style = {};
    this.disabled = false;
  }

  get id() {
    return this._attrs.get("id") || "";
  }

  set id(val) {
    if (val === "" || val == null) this._attrs.delete("id");
    else this._attrs.set("id", String(val));
  }

  get className() {
    return this._attrs.get("class") || "";
  }

  set className(val) {
    if (val == null || val === "") this._attrs.delete("class");
    else this._attrs.set("class", String(val));
  }

  get tabIndex() {
    const raw = this._attrs.get("tabindex");
    return raw == null ? (this.tagName === "BUTTON" ? 0 : -1) : Number(raw);
  }

  set tabIndex(val) {
    this._attrs.set("tabindex", String(val));
  }

  setAttribute(name, value) {
    const key = name.toLowerCase();
    this._attrs.set(key, String(value));
    if (key === "disabled") this.disabled = true;
  }

  getAttribute(name) {
    const key = name.toLowerCase();
    return this._attrs.has(key) ? this._attrs.get(key) : null;
  }

  removeAttribute(name) {
    const key = name.toLowerCase();
    this._attrs.delete(key);
    if (key === "disabled") this.disabled = false;
  }

  hasAttribute(name) {
    return this._attrs.has(name.toLowerCase());
  }

  get textContent() {
    return this.childNodes.map((child) => child.textContent || "").join("");
  }

  set textContent(val) {
    for (const child of [...this.childNodes]) this.removeChild(child);
    if (val !== "" && val != null) this.appendChild(new MiniText(val, this.ownerDocument));
  }

  focus() {
    if (this.ownerDocument) this.ownerDocument.activeElement = this;
  }

  blur() {
    if (this.ownerDocument?.activeElement === this) {
      this.ownerDocument.activeElement = this.ownerDocument.body;
    }
  }

  click() {
    this.dispatchEvent(new MiniEvent("click", { bubbles: true, cancelable: true }));
  }

  querySelectorAll(selector) {
    const results = [];
    const visit = (node) => {
      for (const child of node.childNodes) {
        if (matchesSimpleSelector(child, selector)) results.push(child);
        if (child.childNodes?.length) visit(child);
      }
    };
    visit(this);
    return results;
  }

  querySelector(selector) {
    return this.querySelectorAll(selector)[0] || null;
  }
}

class MiniDocument extends MiniNode {
  constructor() {
    super(9, "#document", null);
    this.ownerDocument = this;
    this.documentElement = new MiniElement("html", this);
    this.head = new MiniElement("head", this);
    this.body = new MiniElement("body", this);
    this.documentElement.appendChild(this.head);
    this.documentElement.appendChild(this.body);
    this.childNodes.push(this.documentElement);
    this.documentElement.parentNode = this;
    this.activeElement = this.body;
    this.defaultView = null;
  }

  createElement(tag) {
    return new MiniElement(tag, this);
  }

  createElementNS(_ns, tag) {
    return new MiniElement(tag, this);
  }

  createTextNode(text) {
    return new MiniText(text, this);
  }

  createComment(text) {
    return new MiniComment(text, this);
  }

  getElementById(id) {
    return this.body.querySelector(`#${id}`);
  }

  querySelector(selector) {
    return this.body.querySelector(selector);
  }

  querySelectorAll(selector) {
    return this.body.querySelectorAll(selector);
  }
}

export function createDomEnvironment() {
  const document = new MiniDocument();
  let reloadCount = 0;
  const windowListeners = new Map();
  const win = {
    document,
    Node: MiniNode,
    Element: MiniElement,
    HTMLElement: MiniElement,
    HTMLIFrameElement: class MiniIFrameElement extends MiniElement {},
    SVGElement: class MiniSvgElement extends MiniElement {},
    DocumentFragment: class MiniDocumentFragment extends MiniNode {},
    Event: MiniEvent,
    KeyboardEvent: MiniEvent,
    MouseEvent: MiniEvent,
    navigator: { userAgent: "node-test" },
    location: {
      pathname: "/",
      search: "",
      hash: "",
      href: "http://localhost:8501/",
      reload() {
        reloadCount += 1;
      },
    },
    history: { state: null, pushState() {}, replaceState() {} },
    requestAnimationFrame(cb) {
      return setTimeout(() => cb(Date.now()), 0);
    },
    cancelAnimationFrame(id) {
      clearTimeout(id);
    },
    _listeners: windowListeners,
    addEventListener(type, listener, options) {
      const capture = typeof options === "boolean" ? options : Boolean(options?.capture);
      const list = windowListeners.get(type) || [];
      if (!list.some((item) => item.listener === listener && item.capture === capture)) {
        list.push({ listener, capture });
        windowListeners.set(type, list);
      }
    },
    removeEventListener(type, listener, options) {
      const capture = typeof options === "boolean" ? options : Boolean(options?.capture);
      const list = windowListeners.get(type);
      if (!list) return;
      windowListeners.set(type, list.filter((item) => !(item.listener === listener && item.capture === capture)));
    },
    dispatchEvent(event) {
      for (const entry of [...(windowListeners.get(event.type) || [])]) {
        entry.listener.call(win, event);
      }
      return !event.defaultPrevented;
    },
  };
  document.defaultView = win;

  const previous = {
    window: globalThis.window,
    document: globalThis.document,
    HTMLElement: globalThis.HTMLElement,
    Element: globalThis.Element,
    Node: globalThis.Node,
    Event: globalThis.Event,
    IS_REACT_ACT_ENVIRONMENT: globalThis.IS_REACT_ACT_ENVIRONMENT,
  };

  globalThis.window = win;
  globalThis.document = document;
  globalThis.HTMLElement = MiniElement;
  globalThis.Element = MiniElement;
  globalThis.Node = MiniNode;
  globalThis.Event = MiniEvent;
  globalThis.IS_REACT_ACT_ENVIRONMENT = true;

  return {
    window: win,
    document,
    MiniEvent,
    getReloadCount: () => reloadCount,
    cleanup() {
      for (const [key, val] of Object.entries(previous)) {
        if (val === undefined) delete globalThis[key];
        else globalThis[key] = val;
      }
    },
  };
}

let sharedViteServer = null;

export async function loadUiModule(relPath) {
  if (!sharedViteServer) {
    sharedViteServer = await createServer({
      root: UI_ROOT,
      server: { middlewareMode: true },
      appType: "custom",
      optimizeDeps: { noDiscovery: true },
      logLevel: "silent",
    });
  }
  return sharedViteServer.ssrLoadModule(relPath);
}

export async function closeUiLoader() {
  if (sharedViteServer) {
    await sharedViteServer.close();
    sharedViteServer = null;
  }
}
