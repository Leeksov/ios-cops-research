# Анализ бинарника — Русский

Статический реверс-инжиниринг iOS-бинарника Unity/il2cpp.

## Содержание

| Файл | Тема |
|---|---|
| [01_обзор_бинарника.md](01_обзор_бинарника.md) | Карта SDK, импорты, глобальные флаги |
| [02_антиотладка.md](02_антиотладка.md) | Методы защиты от отладчика |
| [03_детекция_джейла.md](03_детекция_джейла.md) | Детекция джейлбрейка — все пути и методы |
| [04_целостность.md](04_целостность.md) | FairPlay DRM + App Attest |
| [05_хуки.md](05_хуки.md) | Детекция хуков и инъекций |
| [06_стелс.md](06_стелс.md) | Стелс-техники |
| [07_сайдлоад.md](07_сайдлоад.md) | Детекция сайдлоада / типа сборки |

## Слои защиты — обзор

```
┌─────────────────────────────────────────────────────────────────┐
│                         БИНАРНИК                                │
│                                                                 │
│  [Антиотладка]                                                  │
│    ├── Unity:      sysctl P_TRACED  → sub_311EC                 │
│    └── AdMob:      Mach exc ports   → gadds_fmep                │
│                                                                 │
│  [Детекция джейла]                                              │
│    ├── AdMob:      RC4 список путей (26 путей) → gadjs_gjbs     │
│    ├── AdMob:      путь debugserver           → sub_23D804      │
│    ├── IronSource: plain fopen (26 путей)     → sub_B3B8        │
│    └── App(Swift): fileExists + тест записи  → sub_B41700      │
│                                                                 │
│  [Целостность]                                                  │
│    ├── App:        FairPlay cryptid check     → sub_18AC88      │
│    └── App(Swift): DeviceCheck App Attest     → sub_46080+      │
│                                                                 │
│  [Хуки]                                                         │
│    ├── Mintegral:  GOT сканер (dyld callback) → _mtg_t_s        │
│    └── il2cpp:     objc_setHook_getClass      → sub_1E98E44     │
│                                                                 │
│  [Стелс]                                                        │
│    └── il2cpp:     dlsym+fopen версия iOS     → sub_1E989F4     │
│                                                                 │
│  [Сайдлоад]                                                     │
│    ├── Mintegral:  наличие mobileprovision    → MTGDeviceHandler │
│    ├── IronSource: SC_Info + FairPlay         → +[APMAEU isFAS] │
│    ├── IronSource: полный парсер профиля      → sub_16FA204      │
│    └── AdMob:      байтовый поиск get-task-allow → GADCrashReporter │
└─────────────────────────────────────────────────────────────────┘
```
