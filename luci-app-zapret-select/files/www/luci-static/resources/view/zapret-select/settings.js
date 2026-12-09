'use strict';
'require view';
'require form';
'require rpc';
'require poll';
'require ui';
'require uci';

const object = 'zapret-select';
const status = rpc.declare({ object, method: 'status' });
const actions = {
    apply: rpc.declare({ object, method: 'apply' }),
    update: rpc.declare({ object, method: 'update' }),
    test: rpc.declare({ object, method: 'test' }),
    auto: rpc.declare({ object, method: 'auto' })
};

const targetHint = 'По одному правилу на строку. Домен включает поддомены. Строки с # — комментарии.';
const targetExample = 'example.com\nfull:api.example.com\nkeyword:google\nregex:^ads\\..*\\.com$\n1.1.1.1\n192.0.2.0/24\n2606:4700::/32';
const logNames = {
    apply: 'Применение настроек',
    runtime: 'Обновление WAN',
    update: 'Импорт Flowseal и списков Forkop',
    test: 'Ручная проверка',
    auto: 'Автоподбор для YouTube и Discord',
    daily: 'Ежедневный запуск'
};

function showError(message) {
    ui.addNotification(null, E('p', {}, [message]), 'error');
}

function targetOption(section, description) {
    const option = section.option(form.TextValue, 'targets', 'Домены и IP-адреса', description);
    option.rows = 7;
    option.monospace = true;
    option.placeholder = targetExample;
    return option;
}

return view.extend({
    load() {
        return Promise.all([uci.load('zapret_select'), status()]);
    },

    render(data) {
        const catalog = data[1].presets || {};
        const map = new form.Map('zapret_select', 'Zapret Select');
        let section = map.section(form.NamedSection, 'main', 'settings', 'Общие настройки');
        let option = section.option(form.Flag, 'enabled', 'Включить обработку');
        option.rmempty = false;
        option = section.option(form.DynamicList, 'probe', 'URL для проверки',
            'Введите HTTP/HTTPS-адреса выбранных ресурсов. Для видео укажите также адрес CDN, если он известен.');
        option.placeholder = 'https://www.youtube.com/generate_204';
        option.validate = (_, value) => {
            const values = Array.isArray(value) ? value : [value];
            return values.every(url => !url || /^https?:\/\/[^\s/@]+(?:\/[^\s]*)?$/.test(url))
                ? true : 'Укажите URL, начинающийся с http:// или https://';
        };
        option = section.option(form.Flag, 'daily', 'Ежедневное обновление и проверка',
            'В 04:15 по времени роутера.');
        option.default = '1';
        option.rmempty = false;
        option = section.option(form.Value, 'devices', 'Устройства WAN',
            'Имена Linux-устройств через пробел. Если поле пустое, используются устройства интерфейсов wan и wan6.');
        option.placeholder = 'pppoe-wan eth1';
        option = section.option(form.Value, 'engine', 'Путь к nfqws2');
        option.placeholder = '/opt/zapret2/nfq2/nfqws2';
        option = section.option(form.Value, 'lua_dir', 'Каталог Lua zapret2');
        option.placeholder = '/opt/zapret2/lua';

        section = map.section(form.TypedSection, 'rules', 'Пользовательские списки правил');
        section.anonymous = true;
        section.addremove = true;
        option = section.option(form.Value, 'label', 'Название списка');
        option.rmempty = false;
        targetOption(section, targetHint);

        section = map.section(form.TypedSection, 'strategy', 'Стратегии',
            'Отметьте одну рабочую секцию. В проверку можно включить несколько.');
        section.anonymous = true;
        section.addremove = true;
        option = section.option(form.Value, 'label', 'Название');
        option.rmempty = false;
        option = section.option(form.Flag, 'active', 'Использовать для трафика');
        option.rmempty = false;
        option = section.option(form.Flag, 'check', 'Проверять доступность');
        option.default = '1';
        option.rmempty = false;
        targetOption(section, targetHint);
        option = section.option(form.MultiValue, 'builtin', 'Встроенные списки');
        option.value('discord', 'Discord');
        option.value('youtube', 'YouTube');
        option = section.option(form.Flag, 'youtube_tcp', 'YouTube по TCP',
            'Для выбранных доменов YouTube роутер блокирует начало QUIC-соединения, чтобы клиент перешёл на TCP.');
        option.rmempty = true;
        const ruleLists = uci.sections('zapret_select', 'rules');
        if (ruleLists.length) {
            option = section.option(form.MultiValue, 'rule_list', 'Пользовательские списки');
            ruleLists.forEach(row => option.value(row['.name'], row.label || row['.name']));
        }
        option = section.option(form.ListValue, 'source', 'Источник');
        option.value('manual', 'Свои параметры nfqws2');
        option.value('flowseal', 'Пресет Flowseal');
        option.default = 'manual';
        option = section.option(form.ListValue, 'preset', 'Пресет Flowseal',
            'После обновления каталога откройте страницу заново, чтобы увидеть новые пресеты.');
        option.value('', 'Выберите пресет');
        Object.keys(catalog).forEach(id => option.value(id, catalog[id]));
        option.depends('source', 'flowseal');
        option = section.option(form.TextValue, 'arguments', 'Параметры nfqws2',
            'Для разделения профилей используйте --new.');
        option.depends('source', 'manual');
        option.rows = 5;
        option.monospace = true;
        option.placeholder = '--filter-tcp=443 --payload=tls_client_hello --lua-desync=multisplit:pos=1,midsld';

        const summary = E('p');
        const logs = E('div');
        const buttons = [];
        const refresh = state => {
            summary.textContent = (state.active ? 'Активна: ' + state.active : 'Обработка трафика выключена') +
                ' · Flowseal: ' + (state.release || 'каталог пуст') + (state.busy ? ' · выполняется операция' : '');
            buttons.forEach(button => { button.disabled = !!state.busy; });
            for (const key of Object.keys(logNames)) {
                const text = (state.logs || {})[key] || '';
                const node = logs.querySelector('[data-log="' + key + '"]');
                node.hidden = !text;
                node.querySelector('pre').textContent = text;
            }
        };
        const button = (action, label) => {
            const node = E('button', {
                'class': 'btn cbi-button cbi-button-action',
                'type': 'button',
                'click': () => {
                    node.disabled = true;
                    if (action === 'auto') logs.querySelector('[data-log="auto"]').open = true;
                    return actions[action]().then(reply => {
                        if (!reply.accepted) showError('Дождитесь окончания текущей операции.');
                        return status().then(refresh);
                    }).catch(error => {
                        node.disabled = false;
                        showError(error.message);
                    });
                }
            }, [label]);
            buttons.push(node);
            return node;
        };
        Object.keys(logNames).forEach(key => logs.appendChild(E('details', { 'data-log': key }, [
            E('summary', {}, [logNames[key]]),
            E('pre', { 'style': 'white-space:pre-wrap;overflow-wrap:anywhere;max-height:24em;overflow:auto' })
        ])));
        const tools = E('section', { 'class': 'cbi-section' }, [
            E('h3', {}, ['Проверка и обновление']),
            summary,
            E('p', {}, [
                button('update', 'Обновить стратегии и списки'), ' ',
                button('test', 'Проверить стратегии'), ' ',
                button('auto', 'АВТО · YouTube и Discord'), ' ',
                button('apply', 'Запустить с сохранёнными настройками')
            ]),
            logs
        ]);
        refresh(data[1]);
        poll.add(() => status().then(refresh), 5);
        return map.render().then(node => E('div', {}, [node, tools]));
    }
});
