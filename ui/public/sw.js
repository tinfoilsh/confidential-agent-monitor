// Shows a Perimeter's push notification and brings its console forward when clicked.
self.addEventListener("push", (event) => {
  const { title, body, url } = event.data.json();
  event.waitUntil(
    self.registration.showNotification(title, {
      body,
      data: url,
      tag: url,
      renotify: true,
    }),
  );
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const url = new URL(event.notification.data, self.location.origin);
  if (url.origin !== self.location.origin) return;
  event.waitUntil(
    self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((windows) => {
      const open = windows.find(
        (w) => w.url.split("#")[0] === url.href.split("#")[0],
      );
      return open ? open.focus() : self.clients.openWindow(url.href);
    }),
  );
});
