/* After a confirmation: send the form that was waiting for it once more. The page also has a
   button for browsers without scripts. */
(function () {
  var form = document.querySelector('form[data-resume]');
  if (!form || form.dataset.sent) return;
  form.dataset.sent = '1';
  if (form.requestSubmit) form.requestSubmit(); else form.submit();
})();
