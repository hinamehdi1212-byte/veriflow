/* Veriflow front-end behaviour. Plain JavaScript, no libraries.
   (The strict security policy only allows scripts from files, not inline.) */
document.addEventListener("DOMContentLoaded", function () {

  // ---- mobile menu ----
  var burger = document.getElementById("burger"), menu = document.getElementById("menu");
  if (burger && menu) {
    burger.addEventListener("click", function () {
      var open = menu.classList.toggle("open");
      burger.setAttribute("aria-expanded", open);
    });
  }

  // ---- close flash messages ----
  document.querySelectorAll(".flash-x").forEach(function (b) {
    b.addEventListener("click", function () { b.parentElement.remove(); });
  });

  // ---- animated bars (width comes from data-width) ----
  var bars = document.querySelectorAll("[data-width]");
  requestAnimationFrame(function () {
    setTimeout(function () { bars.forEach(function (b) { b.style.width = b.dataset.width + "%"; }); }, 120);
  });

  // ---- show / hide password ----
  document.querySelectorAll(".pw-toggle").forEach(function (b) {
    b.addEventListener("click", function () {
      var input = b.parentElement.querySelector("input");
      input.type = input.type === "password" ? "text" : "password";
    });
  });

  // ---- password strength meter ----
  var pw = document.getElementById("pw1");
  if (pw) {
    var fill = document.querySelector("#meter i"), txt = document.getElementById("meter-text");
    pw.addEventListener("input", function () {
      var v = pw.value, s = 0;
      if (v.length >= 10) s++;
      if (/[a-z]/.test(v) && /[A-Z]/.test(v)) s++;
      if (/\d/.test(v)) s++;
      if (/[^A-Za-z0-9]/.test(v)) s++;
      var colors = ["#d93a3a", "#d93a3a", "#f5a623", "#7bc043", "#18a865"];
      var words = ["Too weak", "Weak", "Okay", "Good", "Strong"];
      fill.style.width = (s * 25) + "%"; fill.style.background = colors[s]; txt.textContent = v ? words[s] : "Use upper and lower case letters, a number and a symbol.";
    });
  }

  // ---- confirm dialogs (data-confirm) ----
  document.querySelectorAll("form[data-confirm]").forEach(function (f) {
    f.addEventListener("submit", function (e) { if (!confirm(f.dataset.confirm)) e.preventDefault(); });
  });

  // ---- verification wizard ----
  var wiz = document.getElementById("wizard");
  if (!wiz) return;
  var steps = wiz.querySelectorAll(".step"), dots = document.querySelectorAll("#stepper li");
  var prev = document.getElementById("prev"), next = document.getElementById("next"), sub = document.getElementById("submit");
  var err = document.getElementById("form-error"), cur = 0;

  function show(n) {
    cur = n;
    steps.forEach(function (s, i) { s.classList.toggle("on", i === n); });
    dots.forEach(function (d, i) { d.classList.toggle("on", i === n); d.classList.toggle("done", i < n); });
    prev.hidden = n === 0; next.hidden = n === steps.length - 1; sub.hidden = n !== steps.length - 1;
    err.hidden = true;
    if (n === steps.length - 1) buildSummary();
    var st = document.getElementById("stepper"); window.scrollTo({ top: st.getBoundingClientRect().top + window.scrollY - 100, behavior: "smooth" });
  }

  function fail(msg, el) { err.textContent = msg; err.hidden = false; if (el) { el.classList.add("bad"); el.focus(); } return false; }

  function validate(n) {
    var f = wiz.elements;
    wiz.querySelectorAll(".bad").forEach(function (e) { e.classList.remove("bad"); });
    if (n === 0) {
      if (f.full_name.value.trim().length < 3) return fail("Please enter your full name.", f.full_name);
      if (!/^\d{5}-\d{7}-\d$/.test(f.cnic.value.trim())) return fail("CNIC must look like 42201-1234567-1.", f.cnic);
      if (!/^(\+92|0)3\d{2}-?\d{7}$/.test(f.phone.value.replace(/\s/g, ""))) return fail("Mobile number must look like 0300-1234567.", f.phone);
      if (f.city.value.trim().length < 2) return fail("Please enter your city.", f.city);
      if (!f.business_type.value) return fail("Please choose your type of business.", f.business_type);
      var amt = parseInt(f.loan_amount.value, 10);
      if (!(amt >= 5000 && amt <= 5000000)) return fail("Loan amount must be between 5,000 and 5,000,000 PKR.", f.loan_amount);
      if (f.business_idea.value.trim().length < 20) return fail("Please describe your business idea (at least 20 characters).", f.business_idea);
    }
    if (n === 1) {
      if (!f.id_front.files.length) return fail("Please upload the FRONT of your ID card.");
      if (!f.id_back.files.length) return fail("Please upload the BACK of your ID card.");
    }
    if (n === 2 && !f.selfie.files.length) return fail("Please add your selfie.");
    if (n === 3 && !f.consent.checked) return fail("Please tick the consent box to continue.", f.consent);
    return true;
  }

  function buildSummary() {
    var f = wiz.elements, box = document.getElementById("summary");
    var rows = [["Name", f.full_name.value], ["CNIC", f.cnic.value], ["Mobile", f.phone.value], ["City", f.city.value],
                ["Business", f.business_type.value], ["Loan", "PKR " + Number(f.loan_amount.value).toLocaleString()],
                ["ID photos", (f.id_front.files.length && f.id_back.files.length) ? "Front and back added ✓" : "Missing"],
                ["Selfie", f.selfie.files.length ? "Added ✓" : "Missing"]];
    box.textContent = "";
    rows.forEach(function (r) {
      var d = document.createElement("div"), t = document.createElement("dt"), v = document.createElement("dd");
      t.textContent = r[0]; v.textContent = r[1]; d.appendChild(t); d.appendChild(v); box.appendChild(d);
    });
  }

  next.addEventListener("click", function () { if (validate(cur)) show(cur + 1); });
  prev.addEventListener("click", function () { show(cur - 1); });
  wiz.addEventListener("submit", function (e) {
    for (var i = 0; i < steps.length; i++) { if (!validate(i)) { e.preventDefault(); show(i); validate(i); return; } }
    sub.disabled = true; sub.textContent = "Uploading… please wait";
  });
  wiz.addEventListener("keydown", function (e) { if (e.key === "Enter" && e.target.tagName !== "TEXTAREA" && cur < steps.length - 1) { e.preventDefault(); next.click(); } });

  // CNIC auto-format 12345-1234567-1
  var cnic = wiz.elements.cnic;
  cnic.addEventListener("input", function () {
    var d = cnic.value.replace(/\D/g, "").slice(0, 13), o = d.slice(0, 5);
    if (d.length > 5) o += "-" + d.slice(5, 12);
    if (d.length > 12) o += "-" + d.slice(12);
    cnic.value = o;
  });
  wiz.elements.loan_amount.addEventListener("input", function (e) { e.target.value = e.target.value.replace(/\D/g, ""); });
  var area = wiz.elements.business_idea, count = document.getElementById("count");
  area.addEventListener("input", function () { count.textContent = area.value.length; }); count.textContent = area.value.length;

  // photo previews + drag & drop
  wiz.querySelectorAll("[data-drop]").forEach(function (box) {
    var input = box.querySelector("input"), img = box.querySelector(".preview"), body = box.querySelector(".drop-body");
    input.addEventListener("change", function () {
      var file = input.files[0];
      if (!file) { img.hidden = true; body.hidden = false; box.classList.remove("has"); return; }
      if (file.size > 5 * 1024 * 1024) { input.value = ""; fail("That photo is larger than 5 MB. Please choose a smaller one."); return; }
      img.src = URL.createObjectURL(file); img.hidden = false; body.hidden = true; box.classList.add("has"); err.hidden = true;
    });
    ["dragenter", "dragover"].forEach(function (ev) { box.addEventListener(ev, function () { box.classList.add("over"); }); });
    ["dragleave", "drop"].forEach(function (ev) { box.addEventListener(ev, function () { box.classList.remove("over"); }); });
  });
});
