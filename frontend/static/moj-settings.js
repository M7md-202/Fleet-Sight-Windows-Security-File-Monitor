/**
 * Browser UI preferences for MOJ Monitor (localStorage).
 * Legacy: moj_desktop_fim === "1" meant permission granted + opted in.
 */
(function (global) {
  var STORAGE_KEY = "moj_ui_settings";
  var LEGACY_DESKTOP = "moj_desktop_fim";

  var defaults = {
    desktopNotify: true,
    desktopFileHigh: true,
    desktopSecurityHigh: true,
    inPageToasts: true,
    autoRequestPermission: true,
    activityPollMs: 8000,
    activityLogHideNoiseDefault: false,
  };

  function safeParse(raw) {
    if (!raw || typeof raw !== "string") return null;
    try {
      var o = JSON.parse(raw);
      return o && typeof o === "object" ? o : null;
    } catch (e) {
      return null;
    }
  }

  function loadObject() {
    var merged = {};
    var i;
    for (i in defaults) {
      if (Object.prototype.hasOwnProperty.call(defaults, i)) merged[i] = defaults[i];
    }
    var stored = safeParse(
      typeof localStorage !== "undefined" ? localStorage.getItem(STORAGE_KEY) : null
    );
    if (stored) {
      for (i in defaults) {
        if (Object.prototype.hasOwnProperty.call(stored, i)) merged[i] = stored[i];
      }
    } else {
      try {
        if (typeof localStorage !== "undefined" && localStorage.getItem(LEGACY_DESKTOP) === "0") {
          merged.desktopNotify = false;
        }
      } catch (e) {}
    }
    return merged;
  }

  function saveObject(obj) {
    try {
      if (typeof localStorage !== "undefined") {
        localStorage.setItem(STORAGE_KEY, JSON.stringify(obj));
      }
    } catch (e) {}
    syncLegacyDesktopFlag(obj);
    try {
      global.dispatchEvent(new CustomEvent("moj-settings-changed", { detail: obj }));
    } catch (e) {}
  }

  function syncLegacyDesktopFlag(obj) {
    try {
      if (typeof localStorage === "undefined") return;
      if (!obj.desktopNotify) {
        localStorage.setItem(LEGACY_DESKTOP, "0");
        return;
      }
      if (typeof Notification !== "undefined" && Notification.permission === "granted") {
        localStorage.setItem(LEGACY_DESKTOP, "1");
      }
    } catch (e) {}
  }

  var api = {
    defaults: defaults,

    getAll: function () {
      return loadObject();
    },

    get: function (key) {
      var o = loadObject();
      return Object.prototype.hasOwnProperty.call(o, key) ? o[key] : defaults[key];
    },

    set: function (key, value) {
      var o = loadObject();
      o[key] = value;
      saveObject(o);
    },

    setMany: function (patch) {
      var o = loadObject();
      var k;
      for (k in patch) {
        if (Object.prototype.hasOwnProperty.call(patch, k) && Object.prototype.hasOwnProperty.call(defaults, k)) {
          o[k] = patch[k];
        }
      }
      saveObject(o);
    },

    shouldDesktopNotifyBase: function () {
      if (!api.get("desktopNotify")) return false;
      if (typeof localStorage === "undefined") return false;
      try {
        return localStorage.getItem(LEGACY_DESKTOP) === "1";
      } catch (e) {
        return false;
      }
    },

    shouldDesktopNotifyFile: function () {
      return (
        api.shouldDesktopNotifyBase() &&
        !!api.get("desktopFileHigh") &&
        typeof Notification !== "undefined" &&
        Notification.permission === "granted"
      );
    },

    shouldDesktopNotifySecurity: function () {
      return (
        api.shouldDesktopNotifyBase() &&
        !!api.get("desktopSecurityHigh") &&
        typeof Notification !== "undefined" &&
        Notification.permission === "granted"
      );
    },

    shouldInPageToasts: function () {
      return !!api.get("inPageToasts");
    },

    shouldAutoRequestPermission: function () {
      return !!api.get("desktopNotify") && !!api.get("autoRequestPermission");
    },

    getActivityPollMs: function () {
      var n = parseInt(String(api.get("activityPollMs")), 10);
      if (n >= 4000 && n <= 60000) return n;
      return defaults.activityPollMs;
    },

    optInDesktopAfterGrant: function () {
      try {
        if (typeof localStorage !== "undefined") localStorage.setItem(LEGACY_DESKTOP, "1");
      } catch (e) {}
    },

    optOutDesktop: function () {
      try {
        if (typeof localStorage !== "undefined") localStorage.setItem(LEGACY_DESKTOP, "0");
      } catch (e) {}
    },
  };

  global.MojSettings = api;
})(typeof window !== "undefined" ? window : this);
