"use strict";

document.addEventListener("submit", (event) => {
  const message = event.submitter?.dataset.confirm;
  if (message && !window.confirm(message)) event.preventDefault();
});

document.querySelectorAll("[data-select]").forEach((input) => {
  input.addEventListener("focus", () => input.select());
});

const ruleDraft = document.getElementById("rules-draft");
if (ruleDraft) {
  const publish = document.querySelector("[data-rule-publish]");
  const status = document.getElementById("rules-draft-state");
  const initialStatus = status.textContent;
  const saved = publish.hasAttribute("data-draft-saved");
  const rejected = ruleDraft.hasAttribute("data-rejected");
  const warnBeforeLeaving = (event) => {
    event.preventDefault();
    event.returnValue = true;
  };
  const updateDraftState = () => {
    const edited = ruleDraft.value !== ruleDraft.defaultValue;
    const unsaved = edited || rejected;
    publish.disabled = !saved || unsaved;
    status.textContent = edited ? "有未保存的修改。保存草稿后即可发布。" : initialStatus;
    if (unsaved) window.addEventListener("beforeunload", warnBeforeLeaving);
    else window.removeEventListener("beforeunload", warnBeforeLeaving);
  };
  ruleDraft.addEventListener("input", updateDraftState);
  ruleDraft.form.addEventListener("submit", () => window.removeEventListener("beforeunload", warnBeforeLeaving));
  window.addEventListener("pageshow", updateDraftState);
  updateDraftState();
}

const ruleFormat = document.querySelector("[data-rule-format]");
if (ruleFormat) {
  const preview = document.getElementById("rules-preview");
  const outputs = document.querySelectorAll("[data-rule-output]");
  const update = () => {
    preview.value = outputs[ruleFormat.selectedIndex].content.textContent;
    preview.scrollTop = 0;
    preview.scrollLeft = 0;
  };
  ruleFormat.addEventListener("change", update);
  update();
}

const transport = document.querySelector(".transport select[name=mode]");
if (transport) {
  const update = () => document.querySelectorAll("[data-mode]").forEach((field) => {
    field.hidden = field.dataset.mode !== transport.value;
    field.querySelector("input").disabled = field.hidden;
  });
  transport.addEventListener("change", update);
  update();
}
document.querySelectorAll("[data-traffic-plan]").forEach((plan) => {
  const operation = plan.querySelector("[name=traffic_operation]");
  const mode = plan.querySelector("[name=traffic_mode]");
  const startField = plan.querySelector("[data-traffic-start]");
  const endField = plan.querySelector("[data-traffic-end]");
  const start = startField.querySelector("input");
  const end = endField.querySelector("input");
  const initialStart = start.value;
  const initialEnd = end.value;
  const currentMode = plan.dataset.currentMode;
  const editOption = operation?.querySelector('[value="edit"]');
  const submit = plan.querySelector("button[name=action]");
  const quotaPreview = plan.querySelector("[data-quota-preview]");
  const amount = plan.querySelector("[name=traffic_quota_amount]");
  const unit = plan.querySelector("[name=traffic_quota_unit]");
  let editing;
  let customEnd = "";
  const shiftMonths = (anchor, months) => {
    const date = new Date(anchor);
    const day = date.getUTCDate();
    date.setUTCDate(1);
    date.setUTCMonth(date.getUTCMonth() + months + 1, 0);
    date.setUTCDate(Math.min(day, date.getUTCDate()));
    return date;
  };
  const nextEnd = (value, rolling) => {
    const date = new Date(value + "Z");
    if (!Number.isFinite(date.valueOf())) return "";
    const now = new Date(initialStart + "Z");
    let months = 1;
    if (rolling && date < now) {
      months = (now.getUTCFullYear() - date.getUTCFullYear()) * 12
        + now.getUTCMonth() - date.getUTCMonth();
      if (shiftMonths(date, months) <= now) months++;
    }
    return shiftMonths(date, months).toISOString().slice(0, 16);
  };
  const refreshQuotaPreview = () => {
    if (!quotaPreview) return;
    quotaPreview.hidden = operation.value !== "edit";
    const raw = amount.value.trim();
    let limit = BigInt(quotaPreview.dataset.defaultQuota);
    if (raw && /^[0-9]+(?:\.[0-9]+)?$/.test(raw) && raw.length <= amount.maxLength) {
      const [whole, fraction = ""] = raw.split(".");
      const scale = 10n ** BigInt(fraction.length);
      const factor = unit.value === "G" ? 1073741824n : 1048576n;
      limit = (BigInt(whole + fraction) * factor + scale / 2n) / scale;
    } else if (raw) {
      limit = 0n;
    }
    const used = BigInt(quotaPreview.dataset.rx) + BigInt(quotaPreview.dataset.tx);
    quotaPreview.querySelector("[data-quota-impact]").hidden = limit === 0n || used < limit;
  };
  const refresh = () => {
    const edit = operation?.value === "edit";
    if (edit !== editing) {
      start.value = edit ? (start.dataset.currentStart || initialStart) : initialStart;
      customEnd = edit ? end.dataset.currentEnd || "" : "";
      editing = edit;
    }
    const rolling = mode.value === "monthly";
    const configurable = rolling || mode.value === "fixed";
    const calendar = mode.value === "calendar";
    const sameRule = edit && mode.value === currentMode;
    startField.hidden = !configurable && !edit;
    endField.hidden = !configurable && !(edit && calendar);
    start.disabled = !configurable || edit;
    start.required = configurable && !edit;
    start.readOnly = edit;
    end.readOnly = mode.value !== "fixed";
    end.disabled = end.readOnly;
    end.required = mode.value === "fixed";
    if (calendar && edit) {
      const boundary = new Date(Math.max(Date.parse(start.value + "Z"), Date.parse(initialStart + "Z")));
      boundary.setUTCDate(1);
      boundary.setUTCMonth(boundary.getUTCMonth() + 1);
      boundary.setUTCHours(0, 0, 0, 0);
      end.value = sameRule ? end.dataset.currentEnd || "" : boundary.toISOString().slice(0, 16);
    } else if (rolling) {
      end.value = sameRule ? end.dataset.currentEnd || "" : nextEnd(start.value, true);
    } else {
      end.value = customEnd || nextEnd(edit ? initialStart : start.value, false) || initialEnd;
    }
    for (const note of plan.querySelectorAll("[data-traffic-note]")) {
      note.hidden = note.dataset.trafficNote !== mode.value;
    }
    if (operation) {
      plan.querySelector("[data-traffic-edit]").hidden = !edit;
      plan.querySelector("[data-traffic-new]").hidden = edit || !editOption;
      submit.textContent = edit ? "保存修改" : "开启新周期";
      const scheduled = configurable && new Date(start.value + "Z") > new Date();
      submit.dataset.confirm = !edit && editOption
        ? (scheduled ? "现有周期会立即结束，新周期将在所选时间开始。继续吗？" : "开启新周期后，已用量从零开始计量。继续吗？")
        : "";
    }
    refreshQuotaPreview();
  };
  operation?.addEventListener("change", refresh);
  mode.addEventListener("change", refresh);
  start.addEventListener("input", refresh);
  end.addEventListener("change", () => { customEnd = end.value; });
  amount.addEventListener("input", refreshQuotaPreview);
  unit.addEventListener("change", refreshQuotaPreview);
  refresh();
});

document.querySelectorAll("[data-subscription]").forEach((details) => {
  const field = details.querySelector("[data-copy-value]");
  const result = details.querySelector("[data-copy-result]");
  const image = details.querySelector("[data-subscription-qr]");
  const qrButton = details.querySelector("[data-show-subscription-qr]");
  qrButton.addEventListener("click", () => {
    if (!image.hasAttribute("src")) {
      image.addEventListener("error", () => {
        image.hidden = true;
        qrButton.setAttribute("aria-expanded", "false");
        qrButton.textContent = "二维码";
        result.textContent = "二维码加载失败，可复制订阅地址。";
        image.removeAttribute("src");
      }, { once: true });
      image.src = image.dataset.subscriptionQr;
    }
    image.hidden = !image.hidden;
    qrButton.setAttribute("aria-expanded", String(!image.hidden));
    qrButton.textContent = image.hidden ? "二维码" : "隐藏二维码";
  });
  details.querySelector("[data-copy-subscription]").addEventListener("click", async () => {
    field.focus();
    field.select();
    try {
      await navigator.clipboard.writeText(field.value);
      result.textContent = "已复制。";
    } catch {
      result.textContent = "已选中地址，可手动复制。";
    }
  });
});

const volumeUnits = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
function chartVolume(bytes) {
  const position = bytes >= 1 ? Math.min(volumeUnits.length - 1, Math.floor(Math.log(bytes) / Math.log(1024))) : 0;
  return Intl.NumberFormat("zh-CN", { maximumFractionDigits: 1 }).format(bytes / 1024 ** position) + " " + volumeUnits[position];
}

function drawTrafficChart(canvas, rows) {
  const ctx = canvas.getContext("2d");
  if (!ctx) return;
  const { width, height } = canvas.getBoundingClientRect();
  if (width === 0 || height === 0) return;
  const scale = window.devicePixelRatio || 1;
  canvas.width = Math.round(width * scale);
  canvas.height = Math.round(height * scale);
  ctx.scale(scale, scale);
  const left = width < 260 ? 48 : 65;
  const right = width - 14;
  const top = 10;
  const bottom = height - 28;
  const highest = Math.max(1, ...rows.flatMap(({ rx, tx }) => [rx, tx]));
  const x = (i) => left + i * (right - left) / Math.max(1, rows.length - 1);
  const y = (amount) => bottom - (bottom - top) * amount / highest;
  ctx.font = "11px system-ui";
  ctx.fillStyle = "#a4b3ca";
  ctx.textAlign = "right";
  ctx.textBaseline = "middle";
  for (let tick = 0; tick <= 4; tick++) {
    const amount = highest * tick / 4;
    const ordinate = y(amount);
    ctx.fillText(chartVolume(amount), left - 6, ordinate);
    ctx.strokeStyle = "#314158";
    ctx.beginPath();
    ctx.moveTo(left, ordinate);
    ctx.lineTo(right, ordinate);
    ctx.stroke();
  }
  ctx.textAlign = "center";
  rows.forEach(({ day }, i) => {
    const showLabel = width < 230 ? i === 0 || i === rows.length - 1 : width >= 360 || i % 2 === 0;
    if (showLabel) ctx.fillText(day, x(i), bottom + 15);
  });
  for (const [key, color] of [["rx", "#55d8bf"], ["tx", "#8ab7fa"]]) {
    ctx.strokeStyle = color;
    ctx.fillStyle = color;
    ctx.lineWidth = 2;
    ctx.setLineDash(key === "tx" ? [4, 3] : []);
    ctx.beginPath();
    rows.forEach((row, i) => {
      if (i > 0) ctx.lineTo(x(i), y(row[key]));
      else ctx.moveTo(x(i), y(row[key]));
    });
    ctx.stroke();
    rows.forEach((row, i) => {
      ctx.beginPath();
      ctx.arc(x(i), y(row[key]), key === "tx" ? 2 : 3, 0, Math.PI * 2);
      ctx.fill();
    });
  }
}

document.querySelectorAll("[data-traffic-chart]").forEach((canvas) => {
  const rows = canvas.dataset.trafficChart.split(";").filter(Boolean).map((point) => {
    const [day, rx, tx] = point.split(",");
    return { day, rx: Number(rx), tx: Number(tx) };
  });
  const redraw = () => drawTrafficChart(canvas, rows);
  redraw();
  const observer = new ResizeObserver(redraw);
  observer.observe(canvas);
});
