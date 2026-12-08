"use strict";
// Upload through the API, then poll the status endpoint. No report data is built in JavaScript.
document.querySelectorAll("form.scan").forEach((form) => {
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = form.querySelector("button");
    const message = form.querySelector(".message");
    const endpoint = form.dataset.endpoint;
    const body = new FormData();
    body.append("file", form.querySelector("input[type=file]").files[0]);
    button.disabled = true;
    form.querySelector("progress").hidden = false;
    message.textContent = "";
    try {
      const response = await fetch(endpoint, { method: "POST", body, headers: { "X-Requested-With": "apkscan" } });
      const payload = await response.json();
      if (!payload.success) { throw new Error(payload.error.message); }
      window.location.assign(form.dataset.result + encodeURIComponent(payload.data.scan_id));
    } catch (error) {
      message.textContent = error.message || "Upload failed";
      button.disabled = false;
      form.querySelector("progress").hidden = true;
    }
  });
});

const poll = document.querySelector("[data-poll]");
if (poll) {
  const timer = setInterval(async () => {
    const response = await fetch(poll.dataset.poll);
    const payload = await response.json();
    if (!payload.success || !["queued", "running"].includes(payload.data.status)) {
      clearInterval(timer);
      window.location.reload();
      return;
    }
    poll.querySelector("progress").value = payload.data.progress;
    poll.querySelector(".stage").textContent = payload.data.stage;
  }, 2000);
}
