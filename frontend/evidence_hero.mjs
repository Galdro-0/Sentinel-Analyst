const WIDTH = 480;
const HEIGHT = 300;
const TRACKS = [
  [[168, 86], [109, 86], [90, 65], [47, 65]],
  [[168, 149], [70, 149], [51, 167], [31, 167]],
  [[168, 213], [115, 213], [96, 235], [62, 235]],
  [[312, 87], [370, 87], [388, 66], [432, 66]],
  [[312, 150], [391, 150], [413, 167], [448, 167]],
  [[312, 214], [363, 214], [386, 232], [420, 232]],
];
const CORRUPTION = [
  [272, 69, 7], [284, 71, 4], [296, 78, 7], [303, 92, 4], [289, 92, 4],
  [278, 79, 4], [307, 104, 5], [312, 116, 3], [286, 105, 3], [315, 82, 3],
  [172, 201, 8], [164, 214, 5], [178, 219, 5], [159, 229, 4],
];

function path(context, points) {
  context.beginPath();
  context.moveTo(...points[0]);
  for (const point of points.slice(1)) context.lineTo(...point);
}

function drawBug(context) {
  context.save();
  context.translate(240, 144);
  context.lineJoin = "round";
  context.lineCap = "round";
  context.strokeStyle = "#f9ab90";
  context.lineWidth = 2.5;
  context.shadowColor = "#fa7953";
  context.shadowBlur = 9;
  for (const direction of [-1, 1]) {
    const side = (x, y) => [direction * x, y];
    for (const legs of [
      [side(12, -7), side(23, -10), side(30, -17)],
      [side(15, 3), side(31, 3)],
      [side(13, 13), side(23, 16), side(28, 23)],
      [side(7, -20), side(13, -28)],
    ]) {
      path(context, legs);
      context.stroke();
    }
  }
  context.fillStyle = "#f79b81";
  context.beginPath();
  context.ellipse(0, 4, 15, 20, 0, 0, Math.PI * 2);
  context.fill();
  context.beginPath();
  context.arc(0, -16, 9, Math.PI, 0);
  context.fill();
  context.shadowBlur = 0;
  context.strokeStyle = "#742d39";
  path(context, [[0, -10], [0, 21]]);
  context.stroke();
  context.restore();
}

export default function mountMalwareIllustration({ parentElement }) {
  const hero = parentElement.querySelector(".evidence-hero");
  const canvas = hero?.querySelector("canvas");
  const context = canvas?.getContext("2d");
  if (!context) return;

  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  let raf = 0;
  let scale = 1;
  let offsetX = 0;
  let offsetY = 0;
  let w = 0;
  let h = 0;
  let pointer = null;

  function draw(time) {
    if (!w || !h) return;
    context.clearRect(0, 0, w, h);
    context.save();
    context.translate(offsetX, offsetY);
    context.scale(scale, scale);
    context.lineJoin = "round";

    for (const [index, points] of TRACKS.entries()) {
      const end = points.at(-1);
      const near = pointer && Math.abs(pointer.y - end[1]) < 27;
      context.strokeStyle = near ? "#8ef2d9" : "#40877ea6";
      context.lineWidth = near ? 1.8 : 1;
      path(context, points);
      context.stroke();
      context.fillStyle = near ? "#adffea" : "#61c5b2";
      context.beginPath();
      context.arc(...end, near ? 4 : 2.5, 0, Math.PI * 2);
      context.fill();
      if (!reduced.matches) {
        const progress = (time / 1500 + index * 0.22) % 1 * (points.length - 1);
        const segment = Math.floor(progress);
        const fraction = progress - segment;
        const [x, y] = points[segment];
        const [nextX, nextY] = points[segment + 1];
        context.fillStyle = "#83e8d0";
        context.fillRect(x + (nextX - x) * fraction - 2, y + (nextY - y) * fraction - 2, 4, 4);
      }
    }

    context.strokeStyle = "#62c5b26b";
    context.lineWidth = 1.4;
    for (const [x, y, dx, dy] of [[146, 44, 1, 1], [334, 44, -1, 1], [146, 254, 1, -1], [334, 254, -1, -1]]) {
      path(context, [[x + dx * 20, y], [x, y], [x, y + dy * 20]]);
      context.stroke();
    }

    const glow = context.createLinearGradient(180, 61, 308, 238);
    glow.addColorStop(0, "#294b55");
    glow.addColorStop(1, "#112b3a");
    path(context, [[177, 58], [266, 58], [304, 96], [304, 234], [177, 234], [177, 58]]);
    context.fillStyle = glow;
    context.fill();
    context.strokeStyle = "#91d9ce";
    context.lineWidth = 1.6;
    context.stroke();
    path(context, [[266, 59], [266, 96], [303, 96]]);
    context.strokeStyle = "#558c90";
    context.stroke();

    context.fillStyle = "#7db7b86b";
    context.fillRect(192, 82, 33, 2);
    context.fillRect(192, 209, 66, 2);
    context.fillRect(192, 215, 44, 2);
    drawBug(context);

    for (const [x, y, size] of CORRUPTION) {
      const exposed = pointer && Math.hypot(pointer.x - x, pointer.y - y) < 88;
      context.fillStyle = exposed ? "#ffb096" : "#e784668d";
      context.fillRect(x, y, size, size);
    }

    if (pointer && !reduced.matches) {
      const scanY = Math.max(62, Math.min(228, pointer.y));
      const beam = context.createLinearGradient(153, scanY, 328, scanY);
      beam.addColorStop(0, "transparent");
      beam.addColorStop(0.5, "#92ffe0");
      beam.addColorStop(1, "transparent");
      context.fillStyle = beam;
      context.shadowColor = "#65ead4";
      context.shadowBlur = 11;
      context.fillRect(153, scanY, 175, 2);
    }
    context.restore();
  }

  function tick(time) {
    if (!hero.isConnected || reduced.matches) return;
    draw(time);
    raf = requestAnimationFrame(tick);
  }

  function resize() {
    const bounds = canvas.getBoundingClientRect();
    w = bounds.width;
    h = bounds.height;
    const dpr = Math.min(2, devicePixelRatio || 1);
    canvas.width = Math.max(1, Math.round(w * dpr));
    canvas.height = Math.max(1, Math.round(h * dpr));
    context.setTransform(dpr, 0, 0, dpr, 0, 0);
    scale = Math.min(w / WIDTH, h / HEIGHT);
    offsetX = (w - WIDTH * scale) / 2;
    offsetY = (h - HEIGHT * scale) / 2;
    draw(performance.now());
  }

  function move(event) {
    if (event.pointerType === "touch" || !scale) return;
    const bounds = canvas.getBoundingClientRect();
    pointer = {
      x: (event.clientX - bounds.left - offsetX) / scale,
      y: (event.clientY - bounds.top - offsetY) / scale,
    };
    if (reduced.matches) draw(0);
  }

  function leave() {
    pointer = null;
    if (reduced.matches) draw(0);
  }

  function updateMotion() {
    cancelAnimationFrame(raf);
    if (reduced.matches) draw(0);
    else raf = requestAnimationFrame(tick);
  }

  const observer = new ResizeObserver(resize);
  observer.observe(canvas);
  canvas.addEventListener("pointermove", move, { passive: true });
  canvas.addEventListener("pointerleave", leave);
  reduced.addEventListener("change", updateMotion);
  resize();
  updateMotion();
  return () => {
    observer.disconnect();
    cancelAnimationFrame(raf);
    canvas.removeEventListener("pointermove", move);
    canvas.removeEventListener("pointerleave", leave);
    reduced.removeEventListener("change", updateMotion);
  };
}
