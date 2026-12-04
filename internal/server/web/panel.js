"use strict";

document.addEventListener("submit", (event) => {
  const message = event.submitter?.dataset.confirm;
  if (message && !window.confirm(message)) event.preventDefault();
});

document.querySelectorAll("[data-select]").forEach((input) => {
  input.addEventListener("focus", () => input.select());
});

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
document.querySelectorAll(".endpoint-form").forEach((form) => {
  const protocol = form.querySelector("[name=protocol]");
  const update = () => form.querySelectorAll("[data-protocol]").forEach((field) => {
    field.hidden = field.dataset.protocol !== protocol.value;
    field.querySelector("input").disabled = field.hidden;
  });
  protocol.addEventListener("change", update);
  update();
});

document.querySelectorAll("[data-traffic-plan]").forEach((plan) => {
  const operation = plan.querySelector("[name=traffic_operation]");
  const mode = plan.querySelector("[name=traffic_mode]");
  const submit = plan.querySelector("button[type=submit], button[name=action]");
  const show = (selector, visible) => {
    plan.querySelectorAll(selector).forEach((field) => {
      field.hidden = !visible;
      const input = field.querySelector("input, select");
      if (input) input.disabled = !visible;
    });
  };
  const refresh = () => {
    const newPeriod = operation.value === "new";
    const fixed = newPeriod && mode.value === "fixed";
    show("[data-traffic-edit]", !newPeriod);
    show("[data-traffic-new]", newPeriod);
    show("[data-traffic-fixed]", fixed);
    plan.querySelector("[name=traffic_start]").required = fixed;
    plan.querySelector("[name=traffic_months]").required = fixed;
    submit.textContent = newPeriod ? "开启新周期" : "保存修改";
    submit.dataset.confirm = newPeriod ? "开启新周期后，已用量从零开始计量。继续吗？" : "";
  };
  operation.addEventListener("change", refresh);
  mode.addEventListener("change", refresh);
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
