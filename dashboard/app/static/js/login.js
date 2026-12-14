// Prisijungimo puslapio logika (be inline skriptų). Kalba — ta pati, kurią išsaugo valdymo skydas
// (localStorage „lang"); tekstai — iš bendro žodyno i18n.js per data-i18n.

import { state } from "./state.js";
import { applyLabels, t } from "./i18n.js";

// Juostos klaida kaip [žodyno raktas, argumentas], kad perjungus kalbą būtų išversta iš naujo.
let bannerError = null;

function init() {
  const form      = document.getElementById("login-form");
  const userEl    = document.getElementById("username");
  const passEl    = document.getElementById("password");
  const btnEl     = document.getElementById("submit-btn");
  const errBanner = document.getElementById("error-banner");
  const errText   = document.getElementById("error-text");
  const userErr   = document.getElementById("username-err");
  const passErr   = document.getElementById("password-err");
  const togglePw  = document.getElementById("toggle-pw");

  // Kintamas užrašas: data-i18n atnaujinamas, kad applyLabels() jį išverstų perjungus kalbą.
  function setLabel(node, key) {
    node.dataset.i18n = key;
    node.textContent = t(key);
  }

  function renderBanner() {
    errBanner.classList.toggle("hidden", !bannerError);
    if (!bannerError) return;
    const [key, arg] = bannerError;
    const text = t(key);
    errText.textContent = typeof text === "function" ? text(arg) : text;
  }

  function applyLanguage() {
    applyLabels();
    document.documentElement.lang = state.lang;
    renderBanner();
  }

  function showBannerError(key, arg) {
    bannerError = [key, arg];
    renderBanner();
  }

  function clearErrors() {
    bannerError = null;
    renderBanner();
    userErr.classList.add("hidden");
    passErr.classList.add("hidden");
    userEl.classList.remove("border-crit");
    passEl.classList.remove("border-crit");
  }

  // Lauko klaidos tekstas yra login.html (data-i18n) — čia tik parodoma.
  function showFieldError(fieldEl, errEl) {
    fieldEl.classList.add("border-crit");
    errEl.classList.remove("hidden");
  }

  function validate() {
    clearErrors();
    let ok = true;
    if (!userEl.value.trim()) { showFieldError(userEl, userErr); ok = false; }
    if (!passEl.value)        { showFieldError(passEl, passErr); ok = false; }
    return ok;
  }

  // Tekstas pagal atsakymo būseną: serverio „detail" yra tik lietuviškas.
  function showResponseError(res) {
    if (res.status === 401) {
      showBannerError("login_err_invalid");
      passEl.value = "";
      passEl.focus();
    } else if (res.status === 400) {
      showBannerError("login_err_required");
    } else if (res.status === 429) {
      const retry = parseInt(res.headers.get("Retry-After") || "", 10);
      showBannerError("login_err_throttled", retry > 0 ? retry : 0);
    } else {
      showBannerError("login_err_server");
    }
  }

  document.getElementById("lang-btn").addEventListener("click", () => {
    state.lang = state.lang === "lt" ? "en" : "lt";
    localStorage.setItem("lang", state.lang);
    applyLanguage();
  });

  togglePw.addEventListener("click", () => {
    const show = passEl.type === "password";
    passEl.type = show ? "text" : "password";
    setLabel(togglePw, show ? "login_hide" : "login_show");
  });

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!validate()) return;

    btnEl.disabled = true;
    setLabel(btnEl, "login_signing_in");

    try {
      const res = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: userEl.value.trim(),
          password: passEl.value,
        }),
      });

      if (res.ok) {
        const data = await res.json();
        sessionStorage.setItem("auth_token",  data.token);
        sessionStorage.setItem("auth_user",   data.username);
        window.location.replace("/");
      } else {
        showResponseError(res);
      }
    } catch {
      showBannerError("login_err_network");
    } finally {
      btnEl.disabled = false;
      setLabel(btnEl, "login_submit");
    }
  });

  applyLanguage();
}

// Jau prisijungus — iškart į valdymo skydą.
if (sessionStorage.getItem("auth_token")) window.location.replace("/");
else init();
