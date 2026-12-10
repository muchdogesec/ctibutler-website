const demoLink = document.querySelector('[data-product-demo]');
const demoDialog = document.querySelector('.product-demo-dialog');

if (demoLink && typeof demoDialog?.showModal === 'function') {
  const player = demoDialog.querySelector('video');

  demoLink.addEventListener('click', (event) => {
    if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;

    event.preventDefault();
    demoDialog.showModal();
    if (!player.hasAttribute('src')) player.src = demoLink.href;
    player.play().catch(() => {
      // Keep the native controls and direct link available if playback fails.
    });
  });

  demoDialog.addEventListener('close', () => {
    player.pause();
    demoLink.focus();
  });
}

const desktopMedia = window.matchMedia('(min-width: 768px)');
const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)');
const desktopFigures = document.querySelectorAll('[data-desktop-video]');
const desktopPlayers = new Set();
const autoPlayAttempted = new WeakSet();

const visibleFraction = 0.25;
const viewportObserver = new IntersectionObserver((entries) => {
  for (const { target, intersectionRatio } of entries) {
    if (!desktopMedia.matches || !desktopPlayers.has(target)) continue;

    if (intersectionRatio < visibleFraction) {
      target.pause();
    } else if (target.paused && !reducedMotion.matches && !autoPlayAttempted.has(target)) {
      autoPlayAttempted.add(target);
      target.play().catch(() => {
        // Some browsers require the visitor to use the native Play control.
      });
    }
  }
}, { threshold: visibleFraction });

function updateDesktopVideos() {
  if (!desktopMedia.matches) {
    for (const player of desktopPlayers) {
      viewportObserver.unobserve(player);
      player.pause();
      player.removeAttribute('src');
      player.load();
      player.remove();
    }
    desktopPlayers.clear();
    return;
  }

  if (desktopPlayers.size) return;
  if (demoDialog?.open) demoDialog.close();

  for (const figure of desktopFigures) {
    const still = figure.querySelector('img');
    const player = document.createElement('video');
    player.className = 'homepage-video';
    player.controls = true;
    player.muted = true;
    player.playsInline = true;
    player.preload = 'none';
    player.poster = still.src;
    player.src = figure.dataset.desktopVideo;
    player.setAttribute('aria-label', figure.dataset.videoLabel);

    figure.append(player);
    desktopPlayers.add(player);
    viewportObserver.observe(player);
  }
}

desktopMedia.addEventListener('change', updateDesktopVideos);
reducedMotion.addEventListener('change', () => {
  if (!reducedMotion.matches) return;
  for (const player of desktopPlayers) player.pause();
});
updateDesktopVideos();
