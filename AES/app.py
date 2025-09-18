from flask import Flask, render_template, request, jsonify
from AES import AES
import binascii

app = Flask(__name__)

def text_to_hex(text):
    """تحويل النص إلى تمثيل سداسي عشري"""
    return binascii.hexlify(text.encode('utf-8')).decode('utf-8')

def hex_to_text(hex_str):
    """تحويل التمثيل السداسي عشري إلى نص"""
    try:
        return binascii.unhexlify(hex_str).decode('utf-8')
    except:
        return None

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/encrypt', methods=['POST'])
def encrypt():
    try:
        plaintext = request.form['plaintext']
        key = request.form['key']
        
        # تحويل النص والمفتاح إلى أعداد صحيحة
        key_int = int.from_bytes(key.encode('utf-8'), 'big')
        plaintext_int = int.from_bytes(plaintext.encode('utf-8'), 'big')
        
        # تشفير النص
        aes = AES(key_int)
        encrypted = aes.encrypt(plaintext_int)
        
        # تحويل النتيجة إلى تمثيل سداسي عشري
        encrypted_hex = hex(encrypted)[2:]  # إزالة البادئة '0x'
        
        return jsonify({
            'success': True,
            'encrypted': encrypted_hex,
            'key': key
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        })

@app.route('/decrypt', methods=['POST'])
def decrypt():
    try:
        encrypted_hex = request.form['ciphertext']
        key = request.form['key']
        
        # تحويل المفتاح والنص المشفر إلى أعداد صحيحة
        key_int = int.from_bytes(key.encode('utf-8'), 'big')
        encrypted_int = int(encrypted_hex, 16)
        
        # فك تشفير النص
        aes = AES(key_int)
        decrypted_int = aes.decrypt(encrypted_int)
        
        # تحويل النتيجة إلى نص
        # حساب عدد البايتات اللازمة (كل بايت = 8 بت)
        byte_length = (decrypted_int.bit_length() + 7) // 8
        decrypted_bytes = decrypted_int.to_bytes(byte_length, 'big')
        decrypted_text = decrypted_bytes.decode('utf-8')
        
        return jsonify({
            'success': True,
            'decrypted': decrypted_text,
            'key': key
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        })

if __name__ == '__main__':
    app.run(debug=True)