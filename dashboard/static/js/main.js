'use strict';

// ---- Sample email loader ----
async function loadSample(id) {
  const textarea = document.getElementById('emailTextarea');
  if (!textarea) return;

  // Switch to paste tab
  const pasteTab = document.getElementById('paste-tab');
  if (pasteTab) {
    const tab = bootstrap.Tab.getOrCreateInstance(pasteTab);
    tab.show();
  }

  try {
    const res = await fetch(`/sample/${id}`);
    if (!res.ok) throw new Error('Sample not available');
    const data = await res.json();
    textarea.value = data.content;
    textarea.style.border = '1px solid var(--accent)';
    setTimeout(() => { textarea.style.border = ''; }, 1000);
    textarea.focus();
    textarea.scrollTop = 0;
  } catch (e) {
    alert('Could not load sample: ' + e.message);
  }
}

// ---- File select handler ----
function handleFileSelect(input) {
  const zone = document.getElementById('uploadZone');
  const selectedDiv = document.getElementById('selectedFile');
  const nameSpan = document.getElementById('selectedFileName');

  if (input.files && input.files[0]) {
    const file = input.files[0];
    if (nameSpan) nameSpan.textContent = `${file.name} (${(file.size / 1024).toFixed(1)} KB)`;
    if (selectedDiv) selectedDiv.classList.remove('d-none');
  }
}

// ---- Drag-and-drop upload zone ----
document.addEventListener('DOMContentLoaded', () => {
  const zone = document.getElementById('uploadZone');
  if (zone) {
    zone.addEventListener('dragover', (e) => {
      e.preventDefault();
      zone.classList.add('drag-over');
    });
    zone.addEventListener('dragleave', () => zone.classList.remove('drag-over'));
    zone.addEventListener('drop', (e) => {
      e.preventDefault();
      zone.classList.remove('drag-over');
      const files = e.dataTransfer.files;
      if (files.length) {
        const input = document.getElementById('fileInput');
        if (input) {
          input.files = files;
          handleFileSelect(input);
        }
      }
    });
  }

  // ---- Loading overlay on form submit ----
  const forms = document.querySelectorAll('#pasteForm, #uploadForm');
  forms.forEach(form => {
    form.addEventListener('submit', (e) => {
      // Basic validation
      const textarea = form.querySelector('textarea[name="email_text"]');
      const fileInput = form.querySelector('input[type="file"]');

      const hasText = textarea && textarea.value.trim().length > 10;
      const hasFile = fileInput && fileInput.files && fileInput.files.length > 0;

      if (!hasText && !hasFile) {
        e.preventDefault();
        alert('Please paste an email or select a file first.');
        return;
      }

      showLoadingOverlay();
    });
  });
});

// ---- Loading overlay logic ----
function showLoadingOverlay() {
  const overlay = document.getElementById('loadingOverlay');
  if (!overlay) return;
  overlay.classList.remove('d-none');

  const steps = ['step1','step2','step3','step4','step5'];
  let current = 0;

  function advance() {
    if (current > 0) {
      const prev = document.getElementById(steps[current - 1]);
      if (prev) { prev.classList.remove('active'); prev.classList.add('done'); }
    }
    if (current < steps.length) {
      const cur = document.getElementById(steps[current]);
      if (cur) cur.classList.add('active');
      current++;
      const delay = current === 3 ? 1800 : 800; // URL check is slower
      setTimeout(advance, delay);
    }
  }
  advance();
}

// ---- Animate score gauge on report page ----
document.addEventListener('DOMContentLoaded', () => {
  const arc = document.getElementById('scoreArc');
  if (arc) {
    const target = parseFloat(arc.getAttribute('stroke-dashoffset'));
    arc.setAttribute('stroke-dashoffset', '251.2');
    setTimeout(() => {
      arc.style.transition = 'stroke-dashoffset 1.5s cubic-bezier(.4,0,.2,1)';
      arc.setAttribute('stroke-dashoffset', target);
    }, 100);
  }
});
