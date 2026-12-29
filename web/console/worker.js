// Never cache evidence or credentials.
self.addEventListener("notificationclick", event => {
  event.notification.close();
  event.waitUntil(clients.matchAll({type:"window"}).then(list => list.length ? list[0].focus() : clients.openWindow("/")));
});
