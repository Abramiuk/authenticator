const input = document.getElementById('password');
const meterBar = document.getElementById('meter-bar');
const meterLabel = document.getElementById('meter-label');
if (input && meterBar && meterLabel) {
  const update = () => {
    const value = input.value;
    let score = 0;
    if (value.length >= 8) score++;
    if (value.length >= 12) score++;
    if (/[a-zа-яіїєґ]/.test(value) && /[A-ZА-ЯІЇЄҐ]/.test(value)) score++;
    if (/\d/.test(value)) score++;
    if (/[^\p{L}\p{N}]/u.test(value)) score++;
    const colors = ['#dfe5ee', '#e75b67', '#ee8f46', '#e7bd47', '#66b89e', '#25b689'];
    const labels = ['Введіть пароль', 'Дуже слабкий', 'Слабкий', 'Середній', 'Надійний', 'Дуже надійний'];
    if (!value) score = 0;
    meterBar.style.width = `${score * 20}%`;
    meterBar.style.background = colors[score];
    meterLabel.textContent = labels[score];
  };
  input.addEventListener('input', update);
  update();
}
