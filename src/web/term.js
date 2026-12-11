/* Shared xterm.js + WebSocket terminal logic for the admin panel. */
(function () {
  function themeFor(mode) {
    return mode === "dark"
      ? { background: "#11151d", foreground: "#e7edf7", cursor: "#e7edf7", selectionBackground: "#2a4368" }
      : { background: "#1b1f27", foreground: "#e7edf7", cursor: "#e7edf7", selectionBackground: "#2a4368" };
  }

  function createTerminal(opts) {
    opts = opts || {};
    const mount = opts.mount;
    const statusEl = opts.status || null;
    if (!mount) throw new Error("mount element required");
    if (typeof Terminal === "undefined" || typeof FitAddon === "undefined") {
      throw new Error("xterm.js assets not loaded");
    }

    const term = new Terminal({
      fontFamily: 'Consolas, "Courier New", monospace',
      fontSize: 14,
      cursorBlink: true,
      scrollback: 5000,
      theme: themeFor(document.documentElement.dataset.theme),
    });
    const fit = new FitAddon.FitAddon();
    term.loadAddon(fit);
    term.open(mount);
    fit.fit();

    const decoder = new TextDecoder("utf-8");
    let ws = null;
    let closedByUser = false;

    function setStatus(text) {
      if (statusEl) statusEl.textContent = text;
    }

    function sendResize() {
      if (ws && ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: "resize", cols: term.cols, rows: term.rows }));
      }
    }

    function connect() {
      closedByUser = false;
      const proto = location.protocol === "https:" ? "wss:" : "ws:";
      ws = new WebSocket(proto + "//" + location.host + "/term/ws");
      ws.binaryType = "arraybuffer";
      ws.onopen = function () {
        setStatus("已连接");
        term.focus();
        sendResize();
      };
      ws.onmessage = function (ev) {
        if (typeof ev.data === "string") {
          let msg;
          try { msg = JSON.parse(ev.data); } catch (_) { return; }
          if (msg.type === "error") {
            term.writeln("\r\n\x1b[31m" + msg.message + "\x1b[0m");
          }
          return;
        }
        term.write(decoder.decode(new Uint8Array(ev.data)));
      };
      ws.onclose = function () {
        setStatus("已断开");
        if (!closedByUser) {
          setTimeout(function () { if (!closedByUser) connect(); }, 3000);
        }
      };
      ws.onerror = function () { setStatus("连接失败"); };
    }

    function disconnect() {
      closedByUser = true;
      if (ws) {
        try { ws.close(); } catch (_) {}
        ws = null;
      }
      setStatus("已关闭");
    }

    term.onData(function (data) {
      if (ws && ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: "input", data: data }));
      }
    });

    const observer = new ResizeObserver(function () {
      try { fit.fit(); sendResize(); } catch (_) {}
    });
    observer.observe(mount);

    connect();

    return {
      term: term,
      fit: function () { try { fit.fit(); sendResize(); } catch (_) {} },
      connect: connect,
      disconnect: disconnect,
      applyTheme: function () { term.options.theme = themeFor(document.documentElement.dataset.theme); },
      destroy: function () {
        disconnect();
        observer.disconnect();
        term.dispose();
      },
    };
  }

  window.AIBrokerTerminal = createTerminal;
})();
