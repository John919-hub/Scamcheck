(function () {
  "use strict";

  var UI = {
    en: {
      title: "Scam Check",
      lede: "Got a strange message, number, paybill or link? Paste it here before you send any money.",
      labelText: "Paste the message, phone number, paybill or link",
      senderSummary: "Who sent it? (optional)",
      labelSender: "The name or number shown on your phone. Genuine M-PESA messages show \"MPESA\", not a phone number.",
      check: "Check",
      checking: "Checking…",
      why: "Why",
      todo: "What to do",
      report: "Report as a scam",
      reportConfirm: "Report this as a scam? We keep only the phone numbers, paybills, tills and websites in it, never the message itself.",
      reported: "Thank you. Your report helps warn others.",
      nothing: "Nothing to report: we only keep phone numbers, paybills, tills and websites. Include the sender's number or the link and try again.",
      limited: "You have reached today's report limit. Thank you for helping.",
      errGeneric: "Something went wrong. Please try again.",
      errEmpty: "Please paste something to check.",
      errRate: "Too many checks in a short time. Please wait a little and try again.",
      layers: "Checks used",
      lRules: "official facts and rules",
      lCommunity: "community reports",
      lAi: "AI",
      used: "yes", off: "off", skipped: "not needed", unavailable: "unavailable",
      never: "This service will never ask for your PIN, OTP or password.",
      nosafe: "We never say a message is safe. We only point out warning signs. When in doubt, do not send money.",
      privacyOff: "We do not save your message.",
      privacyOn: "We do not save your message. A copy with phone numbers and ID-like numbers removed is sent to an AI service for one of the checks.",
      tag: { warning: "Warning", community: "Reported", ai: "AI", official: "Fact", note: "Note" }
    },
    sw: {
      title: "Kagua Ulaghai",
      lede: "Umepata ujumbe, namba, paybill au kiungo cha kutiliwa shaka? Kibandike hapa kabla hujatuma pesa.",
      labelText: "Bandika ujumbe, namba ya simu, paybill au kiungo",
      senderSummary: "Nani alituma? (si lazima)",
      labelSender: "Jina au namba inayoonekana kwenye simu yako. Jumbe halisi za M-PESA huonyesha \"MPESA\", si namba ya simu.",
      check: "Kagua",
      checking: "Inakagua…",
      why: "Kwa nini",
      todo: "Cha kufanya",
      report: "Ripoti kama ulaghai",
      reportConfirm: "Ripoti hii kama ulaghai? Tunahifadhi tu namba za simu, paybill, till na tovuti zilizomo, kamwe si ujumbe wenyewe.",
      reported: "Asante. Ripoti yako inasaidia kuwaonya wengine.",
      nothing: "Hakuna cha kuripoti: tunahifadhi tu namba za simu, paybill, till na tovuti. Weka namba ya mtumaji au kiungo kisha ujaribu tena.",
      limited: "Umefikia kikomo cha ripoti cha leo. Asante kwa kusaidia.",
      errGeneric: "Hitilafu imetokea. Tafadhali jaribu tena.",
      errEmpty: "Tafadhali bandika kitu cha kukagua.",
      errRate: "Ukaguzi mwingi kwa muda mfupi. Tafadhali subiri kidogo kisha ujaribu tena.",
      layers: "Ukaguzi uliotumika",
      lRules: "ukweli rasmi na kanuni",
      lCommunity: "ripoti za jamii",
      lAi: "AI",
      used: "ndiyo", off: "umezimwa", skipped: "haukuhitajika", unavailable: "haupatikani",
      never: "Huduma hii haitakuomba kamwe PIN, OTP wala nenosiri lako.",
      nosafe: "Hatusemi kamwe kuwa ujumbe ni salama. Tunaonyesha tu dalili za hatari. Ukiwa na shaka, usitume pesa.",
      privacyOff: "Hatuhifadhi ujumbe wako.",
      privacyOn: "Hatuhifadhi ujumbe wako. Nakala isiyo na namba za simu na namba zinazofanana na vitambulisho hutumwa kwa huduma ya AI kwa moja ya ukaguzi.",
      tag: { warning: "Onyo", community: "Imeripotiwa", ai: "AI", official: "Ukweli", note: "Taarifa" }
    }
  };

  var $ = function (id) { return document.getElementById(id); };
  var lang = "en";
  var aiOn = false;
  var last = null; // the last request, used by the Report button
  var lastResult = null;

  try {
    var saved = localStorage.getItem("scamcheck.lang");
    if (saved === "sw" || saved === "en") lang = saved;
  } catch (e) { /* storage can be blocked; that is fine */ }

  function t(key) { return UI[lang][key]; }
  function pick(obj) { return obj[lang] || obj.en; }

  function applyStatic() {
    document.documentElement.lang = lang;
    $("title").textContent = t("title");
    document.title = t("title");
    $("lede").textContent = t("lede");
    $("label-text").textContent = t("labelText");
    $("sender-summary").textContent = t("senderSummary");
    $("label-sender").textContent = t("labelSender");
    $("go").textContent = t("check");
    $("h-why").textContent = t("why");
    $("h-do").textContent = t("todo");
    $("report").textContent = t("report");
    $("never").textContent = t("never");
    $("nosafe").textContent = t("nosafe");
    $("privacy").textContent = aiOn ? t("privacyOn") : t("privacyOff");
    document.querySelectorAll(".lang button").forEach(function (b) {
      b.setAttribute("aria-pressed", b.dataset.lang === lang ? "true" : "false");
    });
    if (lastResult) render(lastResult);
  }

  function showError(key) {
    var el = $("error");
    el.textContent = t(key);
    el.hidden = false;
  }

  function render(r) {
    lastResult = r;
    var verdict = $("verdict");
    verdict.className = "verdict " + r.level;
    $("headline").textContent = pick(r.headline);

    var reasons = $("reasons");
    reasons.textContent = "";
    r.reasons.forEach(function (x) {
      var li = document.createElement("li");
      li.className = x.kind;
      var tag = document.createElement("span");
      tag.className = "tag";
      tag.textContent = UI[lang].tag[x.kind] || UI[lang].tag.note;
      li.appendChild(tag);
      li.appendChild(document.createTextNode(pick(x.text)));
      reasons.appendChild(li);
    });
    $("h-why").hidden = r.reasons.length === 0;

    var steps = $("steps");
    steps.textContent = "";
    r.what_to_do.forEach(function (s) {
      var li = document.createElement("li");
      li.textContent = pick(s);
      steps.appendChild(li);
    });

    var L = r.layers;
    $("layers").textContent = t("layers") + ": " + t("lRules") + " (" + t(L.rules) + "), " +
      t("lCommunity") + " (" + t(L.community) + "), " + t("lAi") + " (" + t(L.ai) + ").";

    $("report").hidden = false;
    $("result").hidden = false;
  }

  function post(url, body) {
    return fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body)
    }).then(function (res) {
      return res.json().catch(function () { return {}; }).then(function (data) {
        return { ok: res.ok, status: res.status, data: data };
      });
    });
  }

  $("form").addEventListener("submit", function (ev) {
    ev.preventDefault();
    $("error").hidden = true;
    var text = $("text").value.trim();
    var sender = $("sender").value.trim();
    if (!text && !sender) { showError("errEmpty"); return; }

    var btn = $("go");
    btn.disabled = true;
    btn.textContent = t("checking");
    last = { text: text, sender: sender };
    $("report-status").textContent = "";

    post("/api/check", last).then(function (res) {
      if (res.ok) {
        render(res.data);
        $("result").scrollIntoView({ behavior: "smooth", block: "start" });
      } else if (res.status === 429) {
        showError("errRate");
      } else if (res.data && res.data.error === "empty") {
        showError("errEmpty");
      } else {
        showError("errGeneric");
      }
    }).catch(function () {
      showError("errGeneric");
    }).then(function () {
      btn.disabled = false;
      btn.textContent = t("check");
    });
  });

  $("report").addEventListener("click", function () {
    if (!last || !window.confirm(t("reportConfirm"))) return;
    var btn = $("report");
    btn.disabled = true;
    post("/api/report", { text: last.text, sender: last.sender, confirm: true })
      .then(function (res) {
        var status = $("report-status");
        if (res.status === 429) status.textContent = t("limited");
        else if (!res.ok) status.textContent = t("errGeneric");
        else if (res.data.reason === "nothing_to_report") status.textContent = t("nothing");
        else if (res.data.limited && !res.data.stored) status.textContent = t("limited");
        else status.textContent = t("reported");
      })
      .catch(function () { $("report-status").textContent = t("errGeneric"); })
      .then(function () { btn.disabled = false; });
  });

  document.querySelectorAll(".lang button").forEach(function (b) {
    b.addEventListener("click", function () {
      lang = b.dataset.lang;
      try { localStorage.setItem("scamcheck.lang", lang); } catch (e) { /* ignore */ }
      applyStatic();
    });
  });

  fetch("/api/health").then(function (r) { return r.json(); })
    .then(function (h) { aiOn = !!h.ai; applyStatic(); })
    .catch(function () { /* page still works */ });

  applyStatic();
})();
