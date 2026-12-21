"use strict";

const importForm = document.querySelector(".history-import form");
importForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const message = importForm.querySelector("[role=status]");
  const button = importForm.querySelector("button");
  button.disabled = true;
  try {
    const response = await fetch(importForm.action, {
      method: "POST",
      headers: { "X-Requested-With": "apkscan" },
      body: new FormData(importForm)
    });
    const result = await response.json();
    if (result.success && result.data.imported) {
      window.location.assign("/history");
    } else {
      message.textContent = result.error?.message || "No new reports matched the selected files.";
    }
  } catch {
    message.textContent = "Could not add reports. Try again.";
  } finally {
    button.disabled = false;
  }
});
