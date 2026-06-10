/* SAP SOD Analyzer — Client-side JS */

document.addEventListener('DOMContentLoaded', function () {

  // ── Drag-and-drop file upload ──
  const dropZone = document.getElementById('dropZone');
  const fileInput = document.getElementById('fileInput');
  const fileNameLabel = document.getElementById('fileName');
  const uploadBtn = document.getElementById('uploadBtn');

  if (dropZone && fileInput) {
    ['dragenter', 'dragover'].forEach(evt =>
      dropZone.addEventListener(evt, e => { e.preventDefault(); dropZone.classList.add('dragover'); })
    );
    ['dragleave', 'drop'].forEach(evt =>
      dropZone.addEventListener(evt, e => { e.preventDefault(); dropZone.classList.remove('dragover'); })
    );
    dropZone.addEventListener('drop', e => {
      const file = e.dataTransfer.files[0];
      if (file) setFile(file);
    });
    dropZone.addEventListener('click', e => {
      if (e.target !== fileInput) fileInput.click();
    });
    fileInput.addEventListener('change', () => {
      if (fileInput.files[0]) setFile(fileInput.files[0]);
    });
  }

  function setFile(file) {
    const dt = new DataTransfer();
    dt.items.add(file);
    fileInput.files = dt.files;
    if (fileNameLabel) fileNameLabel.textContent = file.name;
    if (uploadBtn) uploadBtn.disabled = false;
  }

});
