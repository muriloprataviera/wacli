package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
	"time"

	"github.com/openclaw/wacli/internal/app"
	"github.com/openclaw/wacli/internal/wa"
	"go.mau.fi/whatsmeow"
	waProto "go.mau.fi/whatsmeow/binary/proto"
	"go.mau.fi/whatsmeow/proto/waE2E"
	"go.mau.fi/whatsmeow/util/hkdfutil"
	"google.golang.org/protobuf/proto"
)

// WhatsApp only plays a sound sticker's audio when it is Ogg Opus and the
// mimetype names the codec; plain "audio/ogg" shows the sticker silently.
const soundStickerAudioMIME = "audio/ogg; codecs=opus"

// Recipients drop the audio of sound stickers past roughly 1 MB.
const maxSoundStickerAudioBytes = 1000 * 1000

func uploadStickerAudio(ctx context.Context, client app.WAClient, path string) (*waProto.AudioMessage, error) {
	data, err := readSendFileData(path)
	if err != nil {
		return nil, err
	}
	seconds, err := oggOpusSeconds(data)
	if err != nil {
		return nil, err
	}
	if len(data) > maxSoundStickerAudioBytes {
		return nil, fmt.Errorf("sound sticker audio must be at most %d KB (got %d KB)", maxSoundStickerAudioBytes/1000, len(data)/1000)
	}
	uploadType, err := wa.MediaTypeFromString("audio")
	if err != nil {
		return nil, err
	}
	up, err := client.Upload(ctx, data, uploadType)
	if err != nil {
		return nil, err
	}
	sidecar, err := streamingSidecar(data, up.MediaKey, up.FileEncSHA256)
	if err != nil {
		return nil, err
	}
	return &waProto.AudioMessage{
		URL:               proto.String(up.URL),
		DirectPath:        proto.String(up.DirectPath),
		MediaKey:          up.MediaKey,
		FileEncSHA256:     up.FileEncSHA256,
		FileSHA256:        up.FileSHA256,
		FileLength:        proto.Uint64(up.FileLength),
		Mimetype:          proto.String(soundStickerAudioMIME),
		Seconds:           proto.Uint32(seconds),
		StreamingSidecar:  sidecar,
		MediaKeyTimestamp: proto.Int64(time.Now().Unix()),
		// Without this the recipient shows the sound icon but never plays
		// the clip ("This audio is no longer available" on desktop): sound
		// sticker audio is looked up in the E2EE media key domain.
		ContextInfo: &waE2E.ContextInfo{
			MediaDomainInfo: &waE2E.MediaDomainInfo{
				MediaKeyDomain: waE2E.MediaKeyDomain_MEDIA_KEY_DOMAIN_E2EE.Enum(),
				E2EeMediaKey:   up.MediaKey,
			},
		},
	}, nil
}

// newSoundStickerMessage wraps a sticker carrying audio the way WhatsApp's
// own clients send it: the sticker (with the audio inside it) goes in the
// audioStickerMessage future-proof wrapper, not in the top-level sticker field.
func newSoundStickerMessage(sticker *waProto.StickerMessage, audio *waProto.AudioMessage) *waProto.Message {
	sticker.Audio = &waE2E.StickerMessage_AudioMessage{AudioMessage: audio}
	sticker.MediaKeyTimestamp = audio.MediaKeyTimestamp
	return &waProto.Message{
		AudioStickerMessage: &waProto.FutureProofMessage{
			Message: &waProto.Message{StickerMessage: sticker},
		},
	}
}

// oggOpusSeconds checks that data is an Ogg Opus stream and returns its
// length in whole seconds (at least 1), from the last page's granule position.
func oggOpusSeconds(data []byte) (uint32, error) {
	if !bytes.HasPrefix(data, []byte("OggS")) || !bytes.Contains(data[:min(len(data), 512)], []byte("OpusHead")) {
		return 0, fmt.Errorf("sound sticker audio must be an Ogg Opus file (e.g. ffmpeg -i in.mp3 -vn -map 0:a:0 -ac 1 -c:a libopus out.ogg)")
	}
	last := bytes.LastIndex(data, []byte("OggS"))
	if last < 0 || last+14 > len(data) {
		return 0, fmt.Errorf("sound sticker audio: truncated Ogg file")
	}
	granule := binary.LittleEndian.Uint64(data[last+6 : last+14])
	secs := math.Ceil(float64(granule) / 48000)
	if secs < 1 {
		secs = 1
	}
	return uint32(secs), nil
}

// streamingSidecar rebuilds the upload (AES-CBC ciphertext plus its 10-byte
// MAC) with the same media key and signs it for streaming: the IV is put in
// front, and for each 64 KiB block it takes the first 10 bytes of an
// HMAC-SHA256 over that block plus the 16 bytes after it. Desktop clients
// check it before playing sound sticker audio; phones download the whole
// file and play it even when it is wrong.
func streamingSidecar(plain, mediaKey, fileEncSHA256 []byte) ([]byte, error) {
	keys := hkdfutil.SHA256(mediaKey, nil, []byte(whatsmeow.MediaAudio), 112)
	iv, cipherKey, macKey := keys[:16], keys[16:48], keys[48:80]
	block, err := aes.NewCipher(cipherKey)
	if err != nil {
		return nil, err
	}
	pad := aes.BlockSize - len(plain)%aes.BlockSize
	enc := append(append([]byte{}, plain...), bytes.Repeat([]byte{byte(pad)}, pad)...)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(enc, enc)
	h := hmac.New(sha256.New, macKey)
	h.Write(iv)
	h.Write(enc)
	file := append(enc, h.Sum(nil)[:10]...)
	if sum := sha256.Sum256(file); !bytes.Equal(sum[:], fileEncSHA256) {
		return nil, fmt.Errorf("sound sticker audio: rebuilt ciphertext does not match the upload")
	}
	data := append(append([]byte{}, iv...), file...)
	const chunk = 64 * 1024
	var out []byte
	for start := 0; start < len(data)-16; start += chunk {
		h := hmac.New(sha256.New, macKey)
		h.Write(data[start:min(start+chunk+16, len(data))])
		out = append(out, h.Sum(nil)[:10]...)
	}
	return out, nil
}
