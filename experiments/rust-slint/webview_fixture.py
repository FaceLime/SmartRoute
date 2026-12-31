"""Isolated UI-only analogue for a Windows WebView2 benchmark; no network or data access."""
import html
import threading
import webview

SERVICES = [('OpenCode', 'Не проверено', '—'), ('Claude Web', 'Не проверено', '—'), ('4PDA', 'Не проверено', '—'), ('GitHub', 'Не проверено', '—'), ('Steam · чат', 'Не проверено', '—'), ('Discord · медиа', 'Не проверено', '—'), ('YouTube', 'Не проверено', '—'), ('ChatGPT', 'Не проверено', '—'), ('Gemini', 'Не проверено', '—'), ('Steam · магазин', 'Не проверено', '—'), ('Discord · текст', 'Не проверено', '—'), ('Локальная группа', 'Заблокировано политикой', '—')]

CARDS=''.join(f'<article><b>{html.escape(title)}</b><small>Демо-маршрут</small><span>{html.escape(status)}</span><footer>HTTPS · {html.escape(delay)}</footer></article>' for title,status,delay in SERVICES)
PAGE='''<!doctype html><html lang="ru"><head><meta charset="utf-8"><style>
*{box-sizing:border-box}body{margin:0;font:15px Segoe UI, sans-serif;color:#e5edf7;background:#0d141e;display:flex;min-height:100vh}aside{width:205px;background:#121c29;padding:24px 18px;border-right:1px solid #263648}main{flex:1;padding:24px;min-width:0}h1{font-size:28px;margin:0 0 16px}h2{font-size:22px;margin:0 0 8px}small,footer,p{color:#9db1c7}nav p{padding:9px 0}.box,.stats div,article{background:#152130;border:1px solid #2a3d50;border-radius:10px;padding:14px}.box{margin:12px 0}.stats,.cards{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px}.stats b,article b,article span,article small{display:block;margin-bottom:8px}button{background:#77e1c0;color:#09241c;border:0;border-radius:7px;padding:10px 18px;font:600 14px Segoe UI}article{min-height:113px}article span{color:#edc080;font-size:12px}footer{font-size:12px}.demo{color:#f4c679;font-size:12px}.stats div{min-height:69px}.stats b{font-size:21px}
</style></head><body><aside><h2>SmartRoute</h2><p class="demo">Модель WebView2</p><nav><p>Обзор</p><p>Подписки</p><p>Серверы</p><p>Маршрутизация</p><p>Мониторинг</p><p>Приложения</p><p>Настройки</p></nav></aside><main><h1>Обзор</h1><section class="box"><span class="demo">ОФЛАЙН • ТЕСТОВЫЕ ДАННЫЕ</span><h2>Демонстрация подключения</h2><p>Не изменяет VPN, TUN, DNS или маршруты.</p><button>Демо-подключение</button></section><div class="stats"><div><b>1</b>Подписки</div><div><b>61</b>Узлы</div><div><b>12</b>Сервисы</div><div><b>4.7 МБ</b>Трафик (демо)</div></div><section class="box"><h2>Тест сервисов</h2><button>Проверить (демо)</button><p>Ни одного измерения • никакого сетевого запроса</p><div class="cards">'''+CARDS+'''</div></section></main></body></html>'''

if __name__ == '__main__':
    win=webview.create_window('SmartRoute WebView2 — offline fixture',html=PAGE,width=1280,height=820,min_size=(760,550))
    def initialized(renderer):
        return renderer=='edgechromium'
    win.events.initialized += initialized
    started=threading.Event()
    def loaded():
        if started.is_set(): return
        started.set()
        print('SMARTROUTE_UI_READY',flush=True)
        timer=threading.Timer(20,win.destroy);timer.daemon=True;timer.start()
    win.events.loaded += loaded
    webview.start(gui='edgechromium',debug=False,http_server=False,private_mode=True)
