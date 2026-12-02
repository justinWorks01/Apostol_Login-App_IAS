"use strict";
const $ = id => document.getElementById(id);
$("adminForm").addEventListener("submit", async e => {
  e.preventDefault();
  const msg = $("aMsg");
  msg.className = "msg"; msg.textContent = "Loading…";
  try {
    const res = await fetch("/api/admin/users", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ key: $("key").value })
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || "Something went wrong.");
    const rows = $("rows"); rows.textContent = "";
    data.users.forEach((u, i) => {
      const tr = document.createElement("tr");
      [data.users.length - i, u.username, new Date(u.createdAt).toLocaleString(), u.locked ? "Yes" : "No"].forEach(v => {
        const td = document.createElement("td"); td.textContent = v; tr.appendChild(td);
      });
      rows.appendChild(tr);
    });
    $("tableWrap").classList.remove("hidden");
    msg.className = "msg ok"; msg.textContent = data.users.length + " user(s) registered.";
    $("key").value = "";
  } catch (err) { msg.className = "msg err"; msg.textContent = err.message; $("tableWrap").classList.add("hidden"); }
});
