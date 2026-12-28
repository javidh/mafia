# بازی مافیا / Mafia

A Mafia party game in Persian, English and Finglish. Play on one shared phone, or open a room and let everyone join on their own phone.

Play: https://javidh.github.io/mafia/

- `index.html`: rules and screens
- `net.js`: multi-phone rooms. Messages are encrypted in the browser and relayed by two public MQTT brokers (EMQX, HiveMQ). The room key is only in the link.
- `lib/`: mqtt.js 5.10.1 and qrcode-generator 1.4.4 (both MIT)
