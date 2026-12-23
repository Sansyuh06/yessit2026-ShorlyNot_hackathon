// Bank Portal JavaScript Helpers
document.addEventListener('DOMContentLoaded', () => {
  // Amount quick-select chips on /transfer
  const chips = document.querySelectorAll('.amount-chips .chip');
  const amountInput = document.getElementById('amount');

  if (chips.length > 0 && amountInput) {
    chips.forEach(chip => {
      chip.addEventListener('click', () => {
        chips.forEach(c => c.classList.remove('active'));
        chip.classList.add('active');
        amountInput.value = chip.getAttribute('data-val');
      });
    });
  }

  // Demo account switcher on /login (preserves data-u, data-p, #username, #password)
  const userButtons = document.querySelectorAll('.demo-user-btn');
  const userInput = document.getElementById('username');
  const passInput = document.getElementById('password');

  if (userButtons.length > 0 && userInput && passInput) {
    userButtons.forEach(btn => {
      btn.addEventListener('click', () => {
        userButtons.forEach(b => b.classList.remove('selected'));
        btn.classList.add('selected');
        userInput.value = btn.getAttribute('data-u');
        passInput.value = btn.getAttribute('data-p');
      });
    });
  }

  // Responsive mobile navigation toggle
  const navToggle = document.getElementById('nav-toggle');
  const navLinks = document.getElementById('nav-links');
  if (navToggle && navLinks) {
    navToggle.addEventListener('click', () => {
      const open = navLinks.classList.toggle('open');
      navToggle.setAttribute('aria-expanded', open ? 'true' : 'false');
    });
  }

  // Subtle submit loading feedback on forms
  document.querySelectorAll('form[method="POST"]').forEach(form => {
    form.addEventListener('submit', () => {
      const submitBtn = form.querySelector('button[type="submit"]');
      if (submitBtn && !submitBtn.disabled) {
        submitBtn.dataset.origText = submitBtn.textContent;
        submitBtn.textContent = 'Processing...';
      }
    });
  });
});
