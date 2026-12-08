const endpoint = document.getElementById("endpoint");
const copy = document.getElementById("copy");
const feedback = document.getElementById("feedback");

if (navigator.clipboard?.writeText) {
  copy.hidden = false;
  copy.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(endpoint.value);
      feedback.textContent = "URL copied.";
    } catch {
      endpoint.focus();
      endpoint.select();
      feedback.textContent = "The URL is selected. Copy it using your device’s copy command.";
    }
  });
}
