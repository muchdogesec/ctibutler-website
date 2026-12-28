document.querySelectorAll(".plans").forEach(cards => {
  const plans = [...cards.querySelectorAll(".plan")];
  if (plans.length < 2) return;

  const picker = document.createElement("div");
  picker.className = "plan-picker";
  picker.setAttribute("role", "group");
  picker.setAttribute("aria-label", "Plan");

  const buttons = plans.map((plan, index) => {
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = plan.querySelector("h3").textContent;
    button.setAttribute("aria-pressed", index === 0);
    button.addEventListener("click", () => {
      cards.scrollLeft = index * cards.clientWidth;
    });
    picker.append(button);
    return button;
  });

  cards.before(picker);
  cards.classList.add("with-picker");
  cards.addEventListener("scroll", () => {
    if (!cards.clientWidth) return;
    const current = Math.round(cards.scrollLeft / cards.clientWidth);
    buttons.forEach((button, index) => button.setAttribute("aria-pressed", index === current));
  });
});

// Format high-value multi-year prices without rounding monthly equivalents.
const usd = new Intl.NumberFormat("en", {
  style: "currency", currency: "USD", minimumFractionDigits: 0, maximumFractionDigits: 2,
});
for (const amount of document.querySelectorAll(".plans [data-price]")) {
  amount.textContent = usd.format(Number(amount.dataset.price));
}
