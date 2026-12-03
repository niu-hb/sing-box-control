"use strict";

document.addEventListener("submit", (event) => {
  const message = event.submitter?.dataset.confirm;
  if (message && !window.confirm(message)) event.preventDefault();
});

document.querySelectorAll("[data-select]").forEach((input) => {
  input.addEventListener("focus", () => input.select());
});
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
        qrButton.textContent = "显示二维码";
        result.textContent = "二维码加载失败，可复制订阅地址。";
        image.removeAttribute("src");
      }, { once: true });
      image.src = image.dataset.subscriptionQr;
    }
    image.hidden = !image.hidden;
    qrButton.setAttribute("aria-expanded", String(!image.hidden));
    qrButton.textContent = image.hidden ? "显示二维码" : "隐藏二维码";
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
  const position = bytes > 0 ? Math.min(volumeUnits.length - 1, Math.floor(Math.log(bytes) / Math.log(1024))) : 0;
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
  const left = 65;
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
  rows.forEach(({ day, gap, recorded }, i) => {
    if (width >= 360 || i % 2 === 0) ctx.fillText(day, x(i), bottom + 15);
    if (gap || !recorded) {
      ctx.fillStyle = "#e8b76e";
      ctx.fillText("!", x(i), top + 5);
      ctx.fillStyle = "#a4b3ca";
    }
  });
  for (const [key, color] of [["rx", "#55d8bf"], ["tx", "#8ab7fa"]]) {
    ctx.strokeStyle = color;
    ctx.fillStyle = color;
    ctx.lineWidth = 2;
    ctx.setLineDash(key === "tx" ? [4, 3] : []);
    ctx.beginPath();
    let connected = false;
    rows.forEach((row, i) => {
      if (!row.recorded) {
        connected = false;
        return;
      }
      if (connected) ctx.lineTo(x(i), y(row[key]));
      else ctx.moveTo(x(i), y(row[key]));
      connected = true;
    });
    ctx.stroke();
    rows.forEach((row, i) => {
      if (!row.recorded) return;
      ctx.beginPath();
      ctx.arc(x(i), y(row[key]), key === "tx" ? 2 : 3, 0, Math.PI * 2);
      ctx.fill();
    });
  }
}

document.querySelectorAll("[data-traffic-chart]").forEach((canvas) => {
  const rows = Array.from(canvas.parentElement.querySelectorAll("[data-day]"), ({ dataset }) => ({
    day: dataset.day,
    rx: Number(dataset.rx),
    tx: Number(dataset.tx),
    recorded: dataset.recorded === "true",
    gap: dataset.gap === "true",
  }));
  const redraw = () => drawTrafficChart(canvas, rows);
  redraw();
  const observer = new ResizeObserver(redraw);
  observer.observe(canvas);
});
