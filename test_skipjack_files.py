from pathlib import Path
import io, os, zipfile, time, sys
sys.path.insert(0, str(Path(__file__).parent))
import skipjack_project as sj

folder = Path(__file__).parent / 'skipjack_samples'
folder.mkdir(exist_ok=True)
(folder / 'text.txt').write_text('Skipjack — учебный проект.\nПроверка кириллицы и UTF-8.\n' * 8, encoding='utf-8')

try:
    from PIL import Image, ImageDraw
    im = Image.new('RGB', (160, 110), (244, 246, 248))
    ImageDraw.Draw(im).rectangle((15,15,145,95), outline=(0,0,0), width=3)
    ImageDraw.Draw(im).text((42,46),'SKIPJACK',fill=(0,0,0))
    im.save(folder / 'image.png')
except ImportError:
    import base64
    (folder / 'image.png').write_bytes(__import__('base64').b64decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVQIHWP4z8DwHwAFgAI/ScL/nwAAAABJRU5ErkJggg=='))
with zipfile.ZipFile(folder / 'archive.zip', 'w') as archive:
    archive.write(folder / 'text.txt', arcname='text.txt')
    archive.write(folder / 'image.png', arcname='image.png')
master = bytes.fromhex('00112233445566778899aabbccddeeff00112233')
print('Файл | исходный размер | шифртекст | совпадение | DM хеш (оригинал = восстановлен) | время, с')
for src in [folder/'text.txt', folder/'image.png', folder/'archive.zip']:
    original=src.read_bytes()
    t=time.perf_counter()
    packet = sj.encrypt_bytes(original,master)
    encrypted=src.with_suffix(src.suffix+'.sjk')
    encrypted.write_bytes(packet)
    restored=sj.decrypt_bytes(encrypted.read_bytes(),master)
    restored_path=folder/(src.stem+'_restored'+src.suffix)
    restored_path.write_bytes(restored)
    elapsed = time.perf_counter()-t
    print(f'{src.name} | {len(original)} | {len(packet)} | {original==restored} | {sj.dm_hash(original).hex()} = {sj.dm_hash(restored).hex()} | {elapsed:.4f}')
    assert original == restored
packet=bytearray((folder/'text.txt.sjk').read_bytes())
packet[len(sj.MAGIC)+sj.BLOCK+3] ^= 0x01
try:
    sj.decrypt_bytes(bytes(packet), master)
except ValueError as e:
    print('ПОВРЕЖДЕНИЕ: ',e)
else:
    raise AssertionError('Тест не пройден')
