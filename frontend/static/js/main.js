"use strict";
// Upload through the API, then poll the status endpoint. No report data is built in JavaScript.
document.querySelectorAll("form.scan").forEach((form) => {
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = form.querySelector("button");
    const message = form.querySelector(".message");
    const progress = form.querySelector("progress");
    const endpoint = form.dataset.endpoint;
    const body = new FormData(form);
    button.disabled = true;
    progress.hidden = false;
    message.textContent = "";
    try {
      const response = await fetch(endpoint, { method: "POST", body, headers: { "X-Requested-With": "apkscan" } });
      const payload = await response.json().catch(() => null);
      if (response.ok && payload?.success && payload.data?.scan_id) {
        form.querySelectorAll('.login-credentials input').forEach(input => { input.value = ''; });
        window.location.assign(form.dataset.result + encodeURIComponent(payload.data.scan_id));
        return;
      }
      message.textContent = payload?.error?.message || "The scanner could not accept the upload. Try again.";
    } catch {
      message.textContent = "The upload could not reach the scanner. Try again.";
    }
    button.disabled = false;
    progress.hidden = true;
  });
});

const poll = document.querySelector("[data-poll]");
if (poll) {
  const message = poll.querySelector(".poll-error");
  async function updateProgress() {
    try {
      const response = await fetch(poll.dataset.poll);
      if (response.status === 404) {
        window.location.reload();
        return;
      }
      const payload = await response.json();
      if (!response.ok || !payload.success) {
        throw new Error("Status unavailable");
      }
      if (!["queued", "running"].includes(payload.data.status)) {
        window.location.reload();
        return;
      }
      poll.querySelector("progress").value = payload.data.progress;
      poll.querySelector(".stage").textContent = payload.data.stage;
      message.hidden = true;
      message.textContent = "";
    } catch {
      message.hidden = false;
      message.textContent = "Scan status is temporarily unavailable. Retrying…";
    }
    setTimeout(updateProgress, 2000);
  }
  setTimeout(updateProgress, 2000);
}
