const API = "http://localhost:8000";

const EX = [
  {
    s: "sms",
    t: "[BCA] Akun Anda terdeteksi aktivitas mencurigakan. Verifikasi OTP segera atau akun diblokir permanen.\\nKlik: http://bca-verifikasi.xyz/secure\\nMasukkan nomor kartu dan OTP Anda.",
  },
  {
    s: "telegram",
    t: "Lowongan kerja part time dari rumah.\\nTugas mudah like & subscribe dibayar harian.\\nUntuk aktivasi, transfer biaya admin rekrutmen Rp150.000.",
  },
  {
    s: "sms",
    t: "Paket Anda tertahan bea cukai.\\nKonfirmasi alamat dan bayar ongkir kurang hari ini di http://kurir-validasi.site agar paket bisa dikirim.",
  },
  {
    s: "email",
    t: "Ada login mencurigakan di akun Anda.\\nMasukkan kode pemulihan 6 digit untuk verifikasi ulang akun sekarang juga.",
  },
  {
    s: "sms",
    t: "BCA: Transaksi berhasil. Pembelian di Indomaret Rp 85.000. Saldo: Rp 2.450.000. 25/01/2025 14:32. Bukan transaksi Anda? Hubungi Halo BCA 1500888.",
  },
];

const RISK = {
  AMAN: { e: "✅", c: "aman", l: "AMAN" },
  MENCURIGAKAN: { e: "⚠️", c: "mencurigakan", l: "MENCURIGAKAN" },
  PENIPUAN: { e: "🚨", c: "penipuan", l: "PENIPUAN" },
};

const CAT = {
  "Bank/OTP phishing": "🏦 Phishing Bank",
  "Fake prize/lottery": "🎁 Hadiah Palsu",
  "Government impersonation": "🏛️ Impersonasi Pemerintah",
  "Investment scam": "📈 Investasi Bodong",
  "Person impersonation": "👤 Impersonasi Orang",
  "Job scam": "💼 Lowongan Kerja Palsu",
  "Loan/debt scam": "💸 Pinjol/Utang Palsu",
  "Delivery/package scam": "📦 Paket/Bea Cukai Palsu",
  "Marketplace transaction scam": "🛒 Transaksi Marketplace Palsu",
  "Account takeover": "🔐 Pengambilalihan Akun",
};

let imgFile = null;
let src = "sms";
let stimer = null;

const $ = (id) => document.getElementById(id);
const drop = $("drop");
const submitButton = $("sb");
const removeImageButton = $("remove-image-btn");
const resetButton = $("reset-btn");

document.querySelectorAll(".src").forEach((button) => {
  button.onclick = () => {
    document.querySelectorAll(".src").forEach((item) => item.classList.remove("on"));
    button.classList.add("on");
    src = button.dataset.s;
  };
});

$("tx").oninput = chk;
drop.onclick = () => $("fi").click();
drop.ondragover = (event) => {
  event.preventDefault();
  drop.classList.add("drag");
};
drop.ondragleave = () => drop.classList.remove("drag");
drop.ondrop = (event) => {
  event.preventDefault();
  drop.classList.remove("drag");
  pf(event.dataTransfer.files[0]);
};
$("fi").onchange = (event) => pf(event.target.files[0]);

document.querySelectorAll(".exi[data-example-index]").forEach((button) => {
  button.addEventListener("click", () => {
    ex(Number(button.dataset.exampleIndex));
  });
});

if (submitButton) {
  submitButton.addEventListener("click", run);
}

if (removeImageButton) {
  removeImageButton.addEventListener("click", rmImg);
}

if (resetButton) {
  resetButton.addEventListener("click", reset);
}

function pf(file) {
  if (!file || !file.type.startsWith("image/")) return;

  imgFile = file;
  const reader = new FileReader();
  reader.onload = (event) => {
    $("ip").src = event.target.result;
    $("drop").classList.add("hidden");
    $("ipw").classList.remove("hidden");
    chk();
  };
  reader.readAsDataURL(file);
}

function rmImg() {
  imgFile = null;
  $("ip").src = "";
  $("ipw").classList.add("hidden");
  $("drop").classList.remove("hidden");
  $("fi").value = "";
  chk();
}

function chk() {
  $("sb").disabled = !$("tx").value.trim() && !imgFile;
}

function ex(index) {
  const example = EX[index];
  $("tx").value = example.t;
  src = example.s;

  document.querySelectorAll(".src").forEach((button) => {
    button.classList.toggle("on", button.dataset.s === example.s);
  });

  rmImg();
  chk();
}

function show(view) {
  ["i", "s", "r"].forEach((name) => $("v" + name).classList.add("hidden"));
  $("v" + view).classList.remove("hidden");
}

function animSteps() {
  let index = 0;
  const steps = document.querySelectorAll(".step");
  clearInterval(stimer);

  stimer = setInterval(() => {
    if (index > 0 && index - 1 < steps.length) {
      steps[index - 1].classList.replace("active", "done");
    }

    if (index < steps.length) {
      steps[index].classList.add("active");
      index += 1;
    } else {
      clearInterval(stimer);
    }
  }, 1200);
}

async function run() {
  show("s");
  document.querySelectorAll(".step").forEach((step) => step.classList.remove("active", "done"));
  document.querySelector(".step").classList.add("active");
  animSteps();

  try {
    const fd = new FormData();
    fd.append("message", $("tx").value.trim());
    fd.append("source", src);
    if (imgFile) fd.append("image", imgFile);

    const response = await fetch(`${API}/scan`, { method: "POST", body: fd });
    clearInterval(stimer);

    if (!response.ok) {
      const errorText = await response.text().catch(() => `Error ${response.status}`);
      throw new Error(errorText || `Error ${response.status}`);
    }

    renderResult(await response.json());
  } catch (error) {
    clearInterval(stimer);
    renderErr(error.message);
  }
}

function renderErr(message) {
  show("r");
  $("eb").classList.remove("hidden");
  $("rc").classList.add("hidden");
  $("em").textContent = message;
}

function sc(score) {
  return score <= 30 ? "var(--safe)" : score <= 69 ? "var(--warn)" : "var(--danger)";
}

function esc(value) {
  return String(value == null ? "" : value).replace(/[&<>"']/g, (match) => (
    { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[match]
  ));
}

function trunc(value, max = 80) {
  const text = String(value == null ? "" : value).trim();
  if (!text) return "";
  return text.length > max ? `${text.slice(0, max - 3).trim()}...` : text;
}

function extractSummaryFromEmbeddedJson(raw) {
  const text = String(raw == null ? "" : raw).trim();
  if (!text) return "";

  try {
    const direct = JSON.parse(text);
    if (direct && typeof direct === "object" && typeof direct.summary === "string" && direct.summary.trim()) {
      return direct.summary.trim();
    }
  } catch {}

  const start = text.indexOf("{");
  const end = text.lastIndexOf("}");
  if (start !== -1 && end > start) {
    try {
      const parsed = JSON.parse(text.slice(start, end + 1));
      if (parsed && typeof parsed === "object" && typeof parsed.summary === "string" && parsed.summary.trim()) {
        return parsed.summary.trim();
      }
    } catch {}
  }

  const summaryMatch = text.match(/"summary"\s*:\s*"([\s\S]*?)"/i);
  if (summaryMatch && summaryMatch[1]) {
    return summaryMatch[1]
      .replace(/\\"/g, '"')
      .replace(/\\n/g, "\n")
      .replace(/\\r/g, " ")
      .replace(/\\t/g, " ")
      .replace(/\\\\/g, "\\")
      .trim();
  }

  return "";
}

function cleanDisplayText(raw, maxLen = 420) {
  let text = String(raw == null ? "" : raw).trim();
  if (!text) return "";

  text = text.replace(/```(?:json)?/gi, "").replace(/```/g, "").trim();
  text = text.replace(/<think>[\s\S]*?<\/think>/gi, " ").trim();

  const extracted = extractSummaryFromEmbeddedJson(text);
  if (extracted) text = extracted;

  const finalAnswer = text.match(/final answer\s*:\s*([\s\S]*)/i);
  if (finalAnswer && finalAnswer[1] && finalAnswer[1].trim()) text = finalAnswer[1].trim();

  text = text.replace(/\s{2,}/g, " ").replace(/\n{3,}/g, "\n\n").trim();
  if (text.length > maxLen) text = `${text.slice(0, maxLen - 3).trim()}...`;

  return text;
}

function renderResult(data) {
  show("r");
  $("eb").classList.add("hidden");
  $("rc").classList.remove("hidden");

  const risk = RISK[data.risk_level] || RISK.AMAN;
  const riskClass = risk.c;
  const cats = Array.isArray(data.scam_category)
    ? data.scam_category.filter(Boolean)
    : [data.scam_category].filter(Boolean);
  const scoreVal = data.risk_score == null ? 0 : data.risk_score;
  const categoryLabel = cats.length ? ` · ${cats.map((x) => CAT[x] || x).join(", ")}` : "";

  $("rb").className = `rbg ${riskClass}`;
  $("rs").textContent = scoreVal;

  $("rl").className = `rlv ${riskClass}`;
  $("rl").textContent = `${risk.e} ${risk.l}${categoryLabel}`;

  $("rt").textContent = cats.length
    ? cats.map((x) => CAT[x] || x).join(" · ")
    : "Hasil Analisis Pesan";
  $("rsu").textContent = cleanDisplayText(data.summary, 420) || "Analisis selesai.";

  const meter = $("rm");
  meter.className = `mf ${riskClass}`;
  meter.style.width = "0%";
  requestAnimationFrame(() => setTimeout(() => {
    meter.style.width = (scoreVal || 0) + "%";
  }, 50));

  const warningBox = $("rwb");
  warningBox.innerHTML = "";

  if (data.warning_points && data.warning_points.length) {
    $("rw").classList.remove("hidden");
    data.warning_points.forEach((warning) => {
      const title = cleanDisplayText(warning.title, 80) || "Peringatan";
      const detail = cleanDisplayText(warning.detail, 220) || "";
      const el = document.createElement("div");
      el.className = "wi";
      el.innerHTML = `<span>⚠️</span><span><strong>${esc(title)}</strong><br>${esc(detail)}</span>`;
      warningBox.appendChild(el);
    });
  } else {
    $("rw").classList.add("hidden");
  }

  const advice = (data.advice || [])
    .map((item) => {
      const label = cleanDisplayText(item.label, 70);
      const detail = cleanDisplayText(item.detail, 180);
      return [label, detail].filter(Boolean).join(": ");
    })
    .filter(Boolean)
    .join(" · ")
    || "Jangan klik tautan mencurigakan, jangan berikan OTP, dan verifikasi lewat kanal resmi.";
  $("ra").querySelector("span:last-child").textContent = advice;

  const analysisGrid = $("agb");
  analysisGrid.innerHTML = "";
  const ags = [];

  const ta = data.text_analysis || {};
  const taPills = [];
  const aiMethodLabel = ta.analysis_method === "ollama+heuristic"
    ? "Sumber: Ollama + Heuristik"
    : "Sumber: Rule-based";
  $("aim").textContent = aiMethodLabel;
  $("aid").textContent = cleanDisplayText(ta.summary, 460) || "Ringkasan AI belum tersedia untuk pesan ini.";

  if ((ta.detected_signals || []).length) {
    taPills.push(`<span class="pill pb">${ta.detected_signals.length} sinyal</span>`);
  }
  if ((ta.impersonated_entities || []).length) {
    taPills.push(`<span class="pill pb">${esc(trunc(ta.impersonated_entities.join(", "), 40))}</span>`);
  }
  if ((ta.suspicious_phrases || []).length === 0) {
    taPills.push('<span class="pill po">Teks diperiksa</span>');
  }

  const textScore = Math.min((ta.detected_signals || []).length * 18 + (cats.length * 10), 100);
  ags.push(
    `<div class="ag"><div class="an">📝 Teks</div><div class="asc" style="color:${sc(textScore)}">${textScore}<span class="aof">/100</span></div><div class="pills">${taPills.join("")}</div></div>`,
  );

  const ia = data.image_analysis || {};
  const iaPills = [];
  if ((ia.detected_branding || []).length) {
    iaPills.push(`<span class="pill pb">${esc(trunc(ia.detected_branding.join(", "), 40))}</span>`);
  }
  if ((ia.extracted_text || []).length) {
    iaPills.push('<span class="pill pb">Teks gambar</span>');
  }
  if ((ia.notes || []).length === 0) {
    iaPills.push('<span class="pill po">Tidak ada gambar</span>');
  }
  const imageScore = (ia.extracted_text || []).length ? 40 : 10;
  ags.push(
    `<div class="ag"><div class="an">🖼️ Gambar</div><div class="asc" style="color:${sc(imageScore)}">${imageScore}<span class="aof">/100</span></div><div class="pills">${iaPills.join("")}</div></div>`,
  );

  const la = data.link_analysis || {};
  const suspiciousLinks = (la.findings || []).filter((finding) => finding.suspicious).length;
  const laPills = [];
  if (suspiciousLinks) {
    laPills.push(`<span class="pill pb">${suspiciousLinks} link mencurigakan</span>`);
  }
  if ((la.findings || []).length && !suspiciousLinks) {
    laPills.push('<span class="pill po">Link diperiksa</span>');
  }
  if ((la.findings || []).length === 0) {
    laPills.push('<span class="pill po">Tidak ada link</span>');
  }
  const linkScore = Math.min(suspiciousLinks * 35, 100);
  ags.push(
    `<div class="ag"><div class="an">🔗 Scan Link</div><div class="asc" style="color:${sc(suspiciousLinks * 35)}">${linkScore}<span class="aof">/100</span></div><div class="pills">${laPills.join("")}</div></div>`,
  );

  const wa = data.whois_analysis || {};
  const waPills = [];
  if ((wa.notes || []).length) waPills.push('<span class="pill po">Metadata domain</span>');
  else waPills.push('<span class="pill po">WHOIS belum aktif</span>');

  ags.push(
    `<div class="ag"><div class="an">🌐 WHOIS</div><div class="asc" style="color:${sc(15)}">15<span class="aof">/100</span></div><div class="pills">${waPills.join("")}</div></div>`,
  );

  analysisGrid.innerHTML = ags.join("");
  $("ag").classList.remove("hidden");
}

function reset() {
  $("tx").value = "";
  rmImg();
  chk();
  show("i");
}

document.addEventListener("keydown", (event) => {
  if (event.ctrlKey && event.key === "Enter" && !$("sb").disabled) run();
});
