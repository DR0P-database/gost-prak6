"""Две панели и прокручиваемые журналы (curses)."""
import curses
import locale
import queue
import textwrap
import threading
from dataclasses import replace
from pathlib import Path
from .attacks import ATTACK_SCENARIOS
from .gost_hash import gost3411_94_hex
from .number_theory import analyze_carmichael, carmichael_demo, check_both, is_carmichael
from .signature import Signature, generate_keys, sign, verify
from .system_random import detect_system_profile


class Application:
    PROFILES = (
        ('Быстрый показ', 64, 32, 16, 'До 64 бит — в пределах машинного слова CPU, удобно разбирать вручную.'),
        ('Большие числа', 512, 256, 16, 'Основной режим ГОСТ: p — 512 бит, q — 256 бит (длинная арифметика).'),
        ('Расширенный', 1024, 256, 32, 'p — 1024 бита; повышенная стойкость, генерация дольше.'),
    )

    TAB_NAMES = ('Отправитель', 'Получатель', 'Простота / Кармайкл', 'Атаки')

    def __init__(self, screen):
        self.screen = screen
        self.sys_profile = detect_system_profile()
        self.keys = self.sent = self.received = None
        self.message = 'Привет! Это сообщение подписано.'
        self.logs = [[] for _ in self.TAB_NAMES]
        self.tab = 0
        self.offset = 0
        self.log_expanded = False
        self._last_log_lines = 0
        self._last_log_rows = 1
        self.events = queue.Queue()
        self.cancel = threading.Event()
        self.busy = False
        self.profile = 1
        self.parameters = [512, 256, 16]
        self.verdict = None
        self.computed_hash = None
        self.status = (
            f'CPU: {self.sys_profile.cpu_bits} бит ({self.sys_profile.architecture}). '
            'G — создать ключи, P — режимы, A — атаки.'
        )

    def prompt(self, label, default='', allow_empty=False):
        height, width = self.screen.getmaxyx()
        box_width = min(width - 4, 100)
        dialog = curses.newwin(9, box_width, (height - 9) // 2, (width - box_width) // 2)
        dialog.box()
        dialog.addnstr(1, 2, label, box_width - 4, curses.A_BOLD)
        if default:
            dialog.addnstr(3, 2, 'Сейчас: ' + str(default), box_width - 4)
        hint = (
            'Enter — подтвердить; пустой ввод — режим по умолчанию'
            if allow_empty
            else 'Enter — сохранить; пустой ввод — оставить текущее значение'
        )
        dialog.addnstr(6, 2, hint, box_width - 4)
        field = curses.newwin(1, box_width - 4, (height - 9) // 2 + 4, (width - box_width) // 2 + 2)
        dialog.refresh()
        field.refresh()
        curses.echo()
        curses.curs_set(1)
        try:
            value = field.getstr(4096).decode('utf-8').strip()
            return value if (value or allow_empty) else default
        finally:
            curses.noecho()
            curses.curs_set(0)
            self.screen.touchwin()

    def _choose_dialog(self, title, header_lines, items, initial=0):
        """Универсальный диалог выбора пункта меню стрелками и Enter."""
        height, width = self.screen.getmaxyx()
        bw = min(width - 4, 104)
        bh = min(height - 2, 6 + len(header_lines) + len(items) * 2)
        dialog = curses.newwin(bh, bw, (height - bh) // 2, (width - bw) // 2)
        dialog.keypad(True)
        selected = initial
        while True:
            dialog.erase()
            dialog.box()
            dialog.addnstr(1, 2, title, bw - 4, curses.A_BOLD)
            row = 3
            for line in header_lines:
                if row < bh - 2:
                    dialog.addnstr(row, 2, line, bw - 4)
                row += 1
            for index, (item_title, description) in enumerate(items):
                if row + 1 >= bh - 1:
                    break
                attr = curses.A_REVERSE if index == selected else curses.A_NORMAL
                dialog.addnstr(row, 2, f' {index + 1}. {item_title} ', bw - 4, attr)
                dialog.addnstr(row + 1, 4, description, bw - 6)
                row += 2
            dialog.addnstr(bh - 2, 2, '↑↓ выбрать • Enter применить • Esc отменить', bw - 4)
            dialog.refresh()
            key = dialog.getch()
            if key == curses.KEY_UP:
                selected = (selected - 1) % len(items)
            elif key == curses.KEY_DOWN:
                selected = (selected + 1) % len(items)
            elif key in (10, 13):
                self.screen.touchwin()
                return selected
            elif key == 27:
                self.screen.touchwin()
                return None

    def _confirm_system_profile(self):
        """Показать разрядность CPU и бинарный формат системы перед выбором p и q."""
        lines = self.sys_profile.summary_lines(self.parameters[0], self.parameters[1])
        height, width = self.screen.getmaxyx()
        bw = min(width - 4, 104)
        bh = min(height - 2, len(lines) + 6)
        dialog = curses.newwin(bh, bw, (height - bh) // 2, (width - bw) // 2)
        dialog.keypad(True)
        dialog.box()
        dialog.addnstr(1, 2, 'ШАГ 1: ОПРЕДЕЛЕНИЕ РАЗРЯДНОСТИ СИСТЕМЫ ПЕРЕД ВЫБОРОМ p И q', bw - 4, curses.A_BOLD)
        for index, line in enumerate(lines):
            dialog.addnstr(3 + index, 2, line, bw - 4)
        dialog.addnstr(bh - 2, 2, 'Enter — перейти к вводу сложности (p, q) • Esc — отмена', bw - 4, curses.A_BOLD)
        dialog.refresh()
        try:
            while True:
                key = dialog.getch()
                if key in (10, 13):
                    return True
                if key == 27:
                    return False
        finally:
            self.screen.touchwin()

    def choose_profile(self):
        header = [
            f'Процессор: {self.sys_profile.cpu_bits} бит ({self.sys_profile.architecture}); '
            'хеш ГОСТ Р 34.11-94: всегда 256 бит (32 байта).',
        ]
        items = [
            (
                f'{name}: p={pb}, q={qb}, раундов={rounds} '
                f'(блоков ГОСТ: p={self.sys_profile.blocks_for(pb)}, q={self.sys_profile.blocks_for(qb)})',
                description,
            )
            for name, pb, qb, rounds, description in self.PROFILES
        ]
        chosen = self._choose_dialog('РЕЖИМ ГЕНЕРАЦИИ И СЛОЖНОСТЬ', header, items, initial=self.profile)
        if chosen is not None:
            self.profile = chosen
            self.parameters = list(self.PROFILES[chosen][1:4])
            self.status = 'Режим выбран. G — создать новые ключи.'

    def choose_attack(self):
        if not self.keys:
            raise ValueError('Сначала сгенерируйте ключи: G')
        header = ['Выберите сценарий атаки на ЭЦП ГОСТ Р 34.10-94 (ход вычислений — на вкладке [4] Атаки):']
        items = [(title, desc) for title, desc, _ in ATTACK_SCENARIOS]
        chosen = self._choose_dialog('ДЕМОНСТРАЦИЯ АТАК (ОТПРАВИТЕЛЬ / ПОЛУЧАТЕЛЬ / MITM)', header, items)
        if chosen is not None:
            _, _, runner = ATTACK_SCENARIOS[chosen]
            self.start_job(lambda log: runner(self.keys, self.message, log), 3, 'attack')

    def start_job(self, function, tab, result_kind):
        if self.busy:
            return
        self.busy = True
        self.cancel.clear()
        self.tab, self.offset = tab, 0
        self.status = 'Вычисление… X — отмена генерации'

        def worker():
            try:
                result = function(lambda line: self.events.put(('log', (tab, line))))
                self.events.put((result_kind, result))
            except Exception as error:
                self.events.put(('error', str(error)))
            finally:
                self.events.put(('done', None))

        threading.Thread(target=worker, daemon=True).start()

    def collect(self):
        # Ограничение на один кадр сохраняет отзывчивость при длинном журнале.
        for _ in range(2000):
            try:
                kind, value = self.events.get_nowait()
            except queue.Empty:
                break
            if kind == 'log':
                tab, line = value
                self.logs[tab].append(line)
            elif kind == 'keys':
                self.keys = value
                self.sent = self.received = None
                self.verdict = self.computed_hash = None
                self.status = 'Ключи готовы. M — сообщение, S — подписать, A — атаки'
            elif kind == 'attack':
                self.status = value.summary
            elif kind == 'done':
                self.busy = False
            elif kind == 'error':
                self.status = f'Ошибка: {value}'
            elif kind == 'result':
                self.status = 'Вычисление завершено; полный ход — в журнале'

    def put(self, y, x, text, width, attr=0):
        h, w = self.screen.getmaxyx()
        if 0 <= y < h - 1 and x < w:
            try:
                # Управляющие символы нельзя отдавать curses: они сдвигают курсор.
                line = str(text).replace('\r', '').replace('\n', ' ').expandtabs(4)
                self.screen.addnstr(y, x, line, max(0, min(width, w - x - 1)), attr)
            except curses.error:
                pass

    @staticmethod
    def _signature_fingerprint(signature):
        # Вспомогательный отпечаток записи r:s по ГОСТ Р 34.11-94.
        return gost3411_94_hex(f'{signature.r}:{signature.s}'.encode('utf-8'))

    def packet_lines(self, packet):
        if packet is None:
            return ['Пакета пока нет']
        signature = packet.signature
        fingerprint = self._signature_fingerprint(signature)
        return [
            f'Сообщение: {packet.message}',
            'Переданный ГОСТ Р 34.11-94 сообщения (256 бит):',
            packet.digest,
            f'Подпись r={signature.r}',
            f'Подпись s={signature.s}',
            'ГОСТ Р 34.11-94 записи подписи r:s (доп. отпечаток, 256 бит):',
            fingerprint,
        ]

    def color(self, index):
        return curses.color_pair(index) if curses.has_colors() else 0

    def frame(self, y, x, height, width, title, color=1):
        attr = self.color(color)
        self.put(y, x, '┌' + '─' * (width - 2) + '┐', width + 1, attr)
        for row in range(y + 1, y + height - 1):
            self.put(row, x, '│', 1, attr)
            self.put(row, x + width - 1, '│', 1, attr)
        self.put(y + height - 1, x, '└' + '─' * (width - 2) + '┘', width + 1, attr)
        self.put(y, x + 2, ' ' + title + ' ', width - 4, curses.A_BOLD | attr)

    @staticmethod
    def short(value, width):
        text = str(value)
        return text if len(text) <= width else text[:width // 2 - 2] + ' … ' + text[-width // 2 + 2:]

    def _log_line_attr(self, line):
        """Цветовая подсветка ключевых строк журнала для наглядности."""
        upper = line.upper()
        if any(tag in upper for tag in ('ПОДПИСЬ НЕВЕРНА', 'АТАКА УДАЛАСЬ', 'СОСТАВНОЕ', 'НЕ КАРМАЙКЛ', 'ОШИБКА')):
            return curses.A_BOLD | self.color(3)
        if any(tag in upper for tag in ('ПОДПИСЬ ВЕРНА', 'АТАКА ОТРАЖЕНА', 'ВЕРОЯТНО ПРОСТОЕ', 'ЧИСЛО КАРМАЙКЛА')):
            return curses.A_BOLD | self.color(2)
        if any(tag in upper for tag in ('===', 'ДИАГНОСТИКА', 'МИЛЛЕР', 'ФЕРМА', 'ПРОВЕРКА', 'ПОДПИСАНИЕ', 'ПОЛУЧЕН', 'ПАРАМЕТРЫ:', 'ИТОГ:')):
            return curses.A_BOLD | self.color(1)
        return 0

    @staticmethod
    def _wrap_log(entries, width):
        """Развернуть записи журнала в список визуальных строк заданной ширины."""
        wrapped = []
        for entry in entries:
            for raw in entry.split('\n'):
                clean = raw.replace('\r', '').expandtabs(4)
                wrapped.extend(textwrap.wrap(clean, width) or [''])
        return wrapped

    def _draw_panels(self, w):
        """Отрисовать компактные панели отправителя и получателя (строки 3..14)."""
        half = w // 2
        panels = ((0, 'ОТПРАВИТЕЛЬ', self.sent), (half, 'ПОЛУЧАТЕЛЬ', self.received))
        for x, title, packet in panels:
            width = half - 1
            self.frame(3, x, 12, width, title)
            cw = width - 4
            text = packet.message if packet else (self.message if x == 0 else 'Ожидание передачи сообщения')
            self.put(4, x + 2, 'Сообщение: ' + self.short(text, max(10, cw - 11)), cw)
            self.put(5, x + 2, 'ГОСТ Р 34.11-94 сообщения (256 бит):', cw, self.color(1))
            digest = packet.digest if packet else '—'
            for row, part in enumerate(textwrap.wrap(digest, cw)[:2]):
                self.put(6 + row, x + 2, part, cw)
            self.put(8, x + 2, 'r: ' + (self.short(packet.signature.r, cw - 3) if packet else '—'), cw)
            self.put(9, x + 2, 's: ' + (self.short(packet.signature.s, cw - 3) if packet else '—'), cw)
            if x == 0:
                label = 'Отпечаток подписи r:s (ГОСТ Р 34.11-94):'
                extra = self._signature_fingerprint(packet.signature) if packet else '—'
                state = 'Подписано. [T] Передать →' if packet else '[M] Ввести сообщение   [S] Подписать'
            else:
                label = 'Вычисленный ГОСТ Р 34.11-94 (256 бит):'
                extra = self.computed_hash or 'Нажмите [V] Проверить'
                state = (
                    'ПОДПИСЬ ВЕРНА' if self.verdict is True
                    else ('ПОДПИСЬ НЕВЕРНА' if self.verdict is False else 'Проверка ещё не выполнена')
                )
            self.put(10, x + 2, label, cw, self.color(1))
            for row, part in enumerate(textwrap.wrap(extra, cw)[:2]):
                self.put(11 + row, x + 2, part, cw)
            self.put(13, x + 2, state, cw, curses.A_BOLD | self.color(3 if x and self.verdict is False else 2))

    def draw(self):
        self.screen.erase()
        h, w = self.screen.getmaxyx()
        if h < 26 or w < 100:
            self.put(0, 0, 'Увеличьте терминал минимум до 100×26. Q — выход.', w)
            self.screen.refresh()
            return
        self.put(
            0, 2,
            f'ЦИФРОВАЯ ПОДПИСЬ  /  ГОСТ Р 34.10-94 + ГОСТ Р 34.11-94  /  CPU: {self.sys_profile.cpu_bits} бит ({self.sys_profile.architecture})',
            w - 4, curses.A_BOLD | self.color(1),
        )
        key_state = (
            'Ключи не созданы'
            if not self.keys
            else f'Ключи: p={self.keys.public.p.bit_length()} бит, q={self.keys.public.q.bit_length()} бит'
        )
        busy_state = 'Вычисление… [X] Отменить' if self.busy else 'Готово'
        self.put(
            1, 2,
            f'Сложность: p={self.parameters[0]}, q={self.parameters[1]} бит '
            f'(блоков ГОСТ: {self.sys_profile.blocks_for(self.parameters[0])}/{self.sys_profile.blocks_for(self.parameters[1])})  |  '
            f'{key_state}  |  {busy_state}',
            w - 4, self.color(2),
        )

        if self.log_expanded:
            tab_row = 2
            log_top = 3
        else:
            self._draw_panels(w)
            tab_row = 15
            log_top = 16

        tabs_header = '   '.join(
            f'▸[{i + 1}] {name}◂' if i == self.tab else f'[{i + 1}] {name}'
            for i, name in enumerate(self.TAB_NAMES)
        )
        mode_hint = '[Tab] Свернуть панели' if not self.log_expanded else '[Tab] Показать панели'
        self.put(tab_row, 0, f' {tabs_header}   |   {mode_hint} ', w, curses.A_REVERSE)

        log_box_h = max(4, (h - 4) - log_top)
        inner_rows = max(1, log_box_h - 2)
        inner_width = max(20, w - 4)
        wrapped = self._wrap_log(self.logs[self.tab], inner_width)
        total = len(wrapped)
        self._last_log_lines = total
        self._last_log_rows = inner_rows

        max_offset = max(0, total - inner_rows)
        self.offset = min(self.offset, max_offset)
        end = total - self.offset
        start = max(0, end - inner_rows)
        visible = wrapped[start:end] if total else [
            'Журнал пуст. Нажмите [G] — создать ключи, [C] — проверка Кармайкла, [A] — атаки.'
        ]
        pos_info = f'строки {start + 1}–{end} из {total}' if total else 'пусто'
        log_title = f'ЖУРНАЛ: {self.TAB_NAMES[self.tab]} ({pos_info}) · ↑↓ / PgUp PgDn / Home End'
        self.frame(log_top, 0, log_box_h, w, log_title, color=1)
        for i, line in enumerate(visible):
            self.put(log_top + 1 + i, 2, line, inner_width, self._log_line_attr(line))

        self.put(h - 4, 1, self.status, w - 2, curses.A_BOLD | self.color(2))
        self.put(h - 3, 1, '[G] Ключи  [M] Сообщение  [S] Подписать  [T] Передать  [V] Проверить  [A] Атаки  [P] Режимы', w - 2)
        self.put(h - 2, 1, 'Подмена: [E] Текст [B] Подпись [H] Хеш | [N] Число [C] Кармайкл | [Tab/Z] Весь экран [L] Файл [Q] Выход', w - 2, self.color(1))
        self.screen.refresh()

    def handle(self, key):
        if key in (ord('q'), ord('Q')):
            self.cancel.set()
            return False
        if key == ord('x'):
            self.cancel.set()
        if key in (9, ord('z'), ord('Z')):
            self.log_expanded = not self.log_expanded
            return True
        if key in map(ord, '1234'):
            self.tab, self.offset = key - ord('1'), 0
        max_offset = max(0, self._last_log_lines - self._last_log_rows)
        if key in (curses.KEY_UP, curses.KEY_PPAGE):
            step = 1 if key == curses.KEY_UP else max(5, self._last_log_rows - 2)
            self.offset = min(max_offset, self.offset + step)
        if key in (curses.KEY_DOWN, curses.KEY_NPAGE):
            step = 1 if key == curses.KEY_DOWN else max(5, self._last_log_rows - 2)
            self.offset = max(0, self.offset - step)
        if key == curses.KEY_HOME:
            self.offset = max_offset
        if key == curses.KEY_END:
            self.offset = 0
        if self.busy:
            return True
        char = chr(key).lower() if 0 <= key < 256 else ''
        if char == 'p':
            self.choose_profile()
        elif char == 'a':
            self.choose_attack()
        elif char == 'g':
            if not self._confirm_system_profile():
                return True
            p_bits = int(self.prompt('Размер p в битах (например 9 для небольших чисел)', str(self.parameters[0])))
            q_bits = int(self.prompt('Размер q в битах (например 5; должен быть меньше p)', str(self.parameters[1])))
            rounds = int(self.prompt('Раунды каждого теста простоты', str(self.parameters[2])))
            if not (3 <= q_bits < p_bits <= 4096 and p_bits >= 4):
                raise ValueError('Нужно: 3 ≤ биты q < биты p ≤ 4096')
            if not 1 <= rounds <= 128:
                raise ValueError('Количество раундов: от 1 до 128')
            self.parameters = [p_bits, q_bits, rounds]
            self.start_job(lambda log: generate_keys(p_bits, q_bits, rounds, log, self.cancel.is_set), 2, 'keys')
        elif char == 'm':
            self.message = self.prompt('Сообщение отправителя', self.message)
            self.sent = None
        elif char == 's':
            if not self.keys:
                raise ValueError('Сначала сгенерируйте ключи: G')
            log = self.logs[0].append
            log('\nПОДПИСАНИЕ (секреты видны в журнале отправителя)')
            self.sent = sign(self.message, self.keys, log)
            for line in self.packet_lines(self.sent):
                log(line)
            self.tab, self.offset = 0, 0
            self.status = 'Подписано. T — передать пакет'
        elif char == 't':
            if not self.sent:
                raise ValueError('Сначала подпишите сообщение: S')
            self.received = replace(self.sent)
            self.verdict = self.computed_hash = None
            self.logs[1].extend(['\nПОЛУЧЕН ПАКЕТ', *self.packet_lines(self.received)])
            self.tab, self.offset = 1, 0
            self.status = 'Переданы сообщение, ГОСТ-хеш, r, s. V — проверить'
        elif char in ('v', 'e', 'b', 'h'):
            if not self.received:
                raise ValueError('Сначала передайте пакет: T')
            if char == 'v':
                valid = verify(self.received, self.keys.public, self.logs[1].append)
                self.verdict = valid
                self.computed_hash = gost3411_94_hex(self.received.message.encode('utf-8'))
                self.status = 'ПОДПИСЬ ВЕРНА' if valid else 'ПОДПИСЬ НЕВЕРНА'
            elif char == 'e':
                self.received = replace(self.received, message=self.prompt('Подменить сообщение', self.received.message))
            elif char == 'b':
                r = int(self.prompt('Подменить r', str(self.received.signature.r)))
                s = int(self.prompt('Подменить s', str(self.received.signature.s)))
                self.received = replace(self.received, signature=Signature(r, s))
            else:
                self.received = replace(self.received, digest=self.prompt('Подменить переданный хеш', self.received.digest))
            if char != 'v':
                self.verdict = self.computed_hash = None
                self.logs[1].extend(['\nПАКЕТ ИЗМЕНЁН — требуется новая проверка', *self.packet_lines(self.received)])
                self.status = 'Пакет изменён. V — проверить'
            self.tab, self.offset = 1, 0
        elif char == 'n':
            n = int(self.prompt('Число для проверки простоты и Кармайкла', '561'))
            rounds = int(self.prompt('Раунды', '16'))
            if n.bit_length() > 4096 or not 1 <= rounds <= 128:
                raise ValueError('До 4096 бит; от 1 до 128 раундов')

            def run_check(log):
                is_prime = check_both(n, rounds, log)
                if not is_prime:
                    is_carmichael(n, log)

            self.start_job(run_check, 2, 'result')
        elif char == 'c':
            raw = self.prompt('Число для проверки Кармайкла (пусто — примеры 561, 1105, 1729)', '', allow_empty=True)
            if not raw:
                self.start_job(carmichael_demo, 2, 'result')
            else:
                n = int(raw)
                if n.bit_length() > 4096:
                    raise ValueError('До 4096 бит')
                self.start_job(lambda log: analyze_carmichael(n, log), 2, 'result')
        elif char == 'l':
            path = Path(self.prompt('Файл журнала', 'gost-journal.txt')).expanduser()
            section_names = ('ОТПРАВИТЕЛЬ (СЕКРЕТЫ)', 'ПОЛУЧАТЕЛЬ', 'ПРОСТОТА / КАРМАЙКЛ', 'АТАКИ')
            with path.open('w', encoding='utf-8') as file:
                for name, lines in zip(section_names, self.logs):
                    file.write(name + '\n' + '\n'.join(lines) + '\n\n')
            self.status = f'Журнал сохранён: {path.resolve()}'
        return True

    def run(self):
        curses.curs_set(0)
        self.screen.keypad(True)
        if curses.has_colors():
            curses.start_color()
            curses.use_default_colors()
            for index, color in [(1, curses.COLOR_CYAN), (2, curses.COLOR_GREEN), (3, curses.COLOR_RED)]:
                curses.init_pair(index, color, -1)
        self.screen.timeout(100)
        while True:
            self.collect()
            self.draw()
            try:
                if not self.handle(self.screen.getch()):
                    break
            except (ValueError, OSError) as error:
                self.status = f'Ошибка: {error}'


def main():
    locale.setlocale(locale.LC_ALL, '')
    curses.wrapper(lambda screen: Application(screen).run())
