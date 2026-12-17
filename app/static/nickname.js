(() => {
  const dialog = document.getElementById('nickname-dialog');
  if (!dialog) return;

  const form = dialog.querySelector('form');
  const input = form.elements.nickname;
  const confirm = form.querySelector('[type="submit"]');
  const update = () => {
    const nickname = input.value.trim().normalize();
    confirm.disabled = !nickname || nickname === input.defaultValue.normalize()
      || nickname === input.dataset.current.normalize();
  };

  document.querySelector('.edit-nickname').addEventListener('click', () => {
    form.reset();
    update();
    dialog.showModal();
    input.select();
  });
  input.addEventListener('input', update);
  dialog.querySelector('[type="button"]').addEventListener('click', () => dialog.close());
  form.addEventListener('submit', () => {
    confirm.disabled = true;
    dialog.close();
  });
})();
