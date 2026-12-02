"use strict";
const $ = id => document.getElementById(id);
const views = ["loginView", "regView", "dashView"];
const show = id => views.forEach(v => $(v).classList.toggle("hidden", v !== id));
const say = (el, text, type) => { el.textContent = text; el.className = "msg " + (type || ""); };

async function api(path, method, body) {
  const res = await fetch("/api/" + path, {
    method, credentials: "same-origin",
    headers: body ? { "Content-Type": "application/json" } : undefined,
    body: body ? JSON.stringify(body) : undefined
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || "Something went wrong.");
  return data;
}

async function checkSession() {
  try {
    const me = await api("me", "GET");
    $("dashHello").textContent = "Signed in as " + me.username + ".";
    $("dashSince").textContent = "Member since " + new Date(me.createdAt).toLocaleDateString() + ".";
    show("dashView");
  } catch { show("loginView"); }
}

$("toReg").onclick = e => { e.preventDefault(); say($("lMsg"), ""); show("regView"); };
$("toLogin").onclick = e => { e.preventDefault(); say($("rMsg"), ""); show("loginView"); };

$("regForm").addEventListener("submit", async e => {
  e.preventDefault();
  if ($("rPass").value !== $("rPass2").value) return say($("rMsg"), "Passwords do not match.", "err");
  try {
    await api("register", "POST", { username: $("rUser").value, password: $("rPass").value });
    $("regForm").reset(); show("loginView");
    say($("lMsg"), "Account created. You can log in now.", "ok");
  } catch (err) { say($("rMsg"), err.message, "err"); }
});

$("loginForm").addEventListener("submit", async e => {
  e.preventDefault();
  $("lBtn").disabled = true; say($("lMsg"), "Checking…");
  try {
    await api("login", "POST", { username: $("lUser").value, password: $("lPass").value });
    $("loginForm").reset(); say($("lMsg"), "");
    await checkSession();
  } catch (err) { say($("lMsg"), err.message, "err"); }
  $("lBtn").disabled = false;
});

$("logoutBtn").onclick = async () => {
  await api("logout", "POST");
  show("loginView"); say($("lMsg"), "You have been logged out.", "ok");
};

checkSession();
