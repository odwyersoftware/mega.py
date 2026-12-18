"""
In memory stand-in for the Mega API and its storage servers
"""
import re

from mega.crypto import make_id

API_URL = 'https://g.api.mega.co.nz/cs'
STORAGE_URL = 'https://storage.example'
USER_ID = 'user1234567'
ENOENT = -9
EMFAREQUIRED = -26


class FakeServer:
    def __init__(self):
        self.users = {}
        self.nodes = {}
        self.public_handles = {}
        self.share_keys = []
        self.shares = []
        self.contents = {}
        self.contacts = []
        self.sid = None
        self.commands = {
            'a': self._api_a,
            'd': self._api_d,
            'f': self._api_f,
            'g': self._api_g,
            'l': self._api_l,
            'm': self._api_m,
            'p': self._api_p,
            's2': self._api_s2,
            'u': self._api_u,
            'ug': self._api_ug,
            'up': self._api_up,
            'uq': self._api_uq,
            'ur': self._api_ur,
            'us': self._api_us,
            'us0': self._api_us0,
        }
        for handle, node_type in (('rootnode', 2), ('inboxnod', 3),
                                  ('trashnod', 4)):
            self.add_node(handle, '', node_type)

    def start(self, mocker):
        mocker.post(API_URL, json=self._api)
        mocker.post(re.compile(f'{STORAGE_URL}/ul/'), text=self._upload)
        mocker.get(re.compile(f'{STORAGE_URL}/dl/'), content=self._download)

    def add_node(self, handle, parent, node_type, attributes='', key=''):
        self.nodes[handle] = {
            'h': handle,
            'p': parent,
            'u': USER_ID,
            't': node_type,
            'a': attributes,
            'k': key and f'{USER_ID}:{key}',
        }
        return self.nodes[handle]

    def _api(self, request, context):
        self.sid = request.qs.get('sid')
        results = []
        for command in request.json():
            results.append(self.commands[command['a']](command))
        return results

    def _upload(self, request, context):
        _, _, upload_id, offset = request.path.split('/')
        chunks = self.contents.setdefault(upload_id, {})
        chunks[int(offset)] = request.body or b''
        return upload_id

    def _download(self, request, context):
        chunks = self.contents[request.path.rsplit('/', 1)[1]]
        return b''.join(chunks[offset] for offset in sorted(chunks))

    def _api_up(self, command):
        self.users[USER_ID] = {'k': command['k'], 'tsid': command['ts']}
        return USER_ID

    def _api_us0(self, command):
        salt = self.users[command['user']].get('salt')
        return {'v': 2, 's': salt} if salt else {'v': 1}

    def _api_us(self, command):
        user = self.users[command['user']]
        if user.get('uh') != command.get('uh'):
            return ENOENT
        if user.get('mfa') != command.get('mfa'):
            return EMFAREQUIRED
        return {'k': user['k'], 'tsid': user['tsid']}

    def _api_f(self, command):
        if 'p' in command:
            node = self.nodes[self.public_handles[command['p']]]
            return {'f': [node]}
        return {
            'f': [dict(node) for node in self.nodes.values()],
            'ok': self.share_keys,
            's': self.shares,
        }

    def _api_u(self, command):
        return {'p': f'{STORAGE_URL}/ul/{make_id(8).lower()}'}

    def _api_p(self, command):
        created = []
        for new_node in command['n']:
            node = self.add_node(make_id(8), command['t'], new_node['t'],
                                 new_node['a'], new_node['k'])
            if 'ph' in new_node:
                source = self.nodes[self.public_handles[new_node['ph']]]
                node['content'] = source['content']
            elif new_node['t'] == 0:
                node['content'] = new_node['h']
            created.append(node)
        return {'f': created}

    def _api_g(self, command):
        handle = command.get('n') or self.public_handles[command['p']]
        node = self.nodes[handle]
        chunks = self.contents[node['content']]
        return {
            's': sum(len(chunk) for chunk in chunks.values()),
            'at': node['a'],
            'g': f'{STORAGE_URL}/dl/{node["content"]}',
        }

    def _api_a(self, command):
        self.nodes[command['n']]['a'] = command['attr']
        return 0

    def _api_m(self, command):
        self.nodes[command['n']]['p'] = command['t']
        return 0

    def _api_d(self, command):
        del self.nodes[command['n']]
        return 0

    def _api_l(self, command):
        for public_handle, handle in self.public_handles.items():
            if handle == command['n']:
                return public_handle
        public_handle = f'-{make_id(6)}_'
        self.public_handles[public_handle] = command['n']
        return public_handle

    def _api_s2(self, command):
        handle = command['n']
        self.share_keys.append({
            'h': handle,
            'ha': command['ha'],
            'k': command['ok']
        })
        self.shares.append({'h': handle, 'u': 'EXP', 'r': 0})
        self.nodes[handle]['k'] += f'/{handle}:{command["cr"][2][2]}'
        return {'r': [0]}

    def _api_ur(self, command):
        self.contacts.append((command['u'], command['l']))
        return 0

    def _api_ug(self, command):
        return {'u': USER_ID}

    def _api_uq(self, command):
        if 'pro' in command:
            return {'balance': [['1.00', 'EUR']]}
        return {'cstrg': 3 * 1024**3, 'mstrg': 20 * 1024**3}
