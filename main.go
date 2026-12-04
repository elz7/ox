package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/gotd/contrib/bg"
	"github.com/gotd/td/session"
	"github.com/gotd/td/session/tdesktop"
	"github.com/gotd/td/telegram"
	"github.com/gotd/td/tg"
	"github.com/yeka/zip"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"golang.org/x/term"
)

var cipherAlgorithm = zip.AES128Encryption
var log *zap.Logger

func init() {
	cfg := zap.NewProductionConfig()
	cfg.Encoding = "console"
	cfg.Level = zap.NewAtomicLevelAt(zap.InfoLevel)

	cfg.EncoderConfig.TimeKey = ""
	cfg.EncoderConfig.CallerKey = ""
	cfg.EncoderConfig.EncodeLevel = zapcore.CapitalColorLevelEncoder

	cfg.DisableCaller = true
	cfg.DisableStacktrace = true

	log, _ = cfg.Build()
}

func usageEng() {
	fmt.Println("Usage")
	fmt.Printf("\t%s [arguments] [file]\n", filepath.Base(os.Args[0]))
	fmt.Println("\t\tA tool that encrypts and renames the current tdata directory,")
	fmt.Println("\t\treplacing it with the contents of the specified archive.")
	fmt.Println("Arguments")
	fmt.Println("\t--alg, -a\t\tThe cipher algorithm, accepts: aes128, aes256 (default: aes128)")
	fmt.Println("\t--out, -o\t\tOutput name for the current tdata directory")
	fmt.Println("\t\t\t\t(default: tdata + account metadata)")
	fmt.Println("\t--check, -c\t\tOnly check accounts in the current tdata directory")
	fmt.Println("\t--encrypt, -e\t\tEncrypt and delete the current tdata directory")
	fmt.Println("\t--decrypt, -d\t\tDecrypt the specified archive back into tdata")
	os.Exit(0)
}

func main() {
	var out string
	var curDir string
	var replaceFile string
	var password string
	var algorithm string

	var justCheck bool
	var justEncrypt bool
	var justDecrypt bool

	flag.Usage = usageEng
	flag.StringVar(&out, "out", "", "")
	flag.StringVar(&out, "o", "", "")
	flag.BoolVar(&justCheck, "check", false, "")
	flag.BoolVar(&justCheck, "c", false, "")
	flag.BoolVar(&justEncrypt, "encrypt", false, "")
	flag.BoolVar(&justEncrypt, "e", false, "")
	flag.BoolVar(&justDecrypt, "decrypt", false, "")
	flag.BoolVar(&justDecrypt, "d", false, "")
	flag.StringVar(&algorithm, "alg", "aes128", "")
	flag.StringVar(&algorithm, "a", "aes128", "")
	flag.Parse()

	switch strings.ToLower(algorithm) {
	case "aes128":
		cipherAlgorithm = zip.AES128Encryption
	case "aes256":
		cipherAlgorithm = zip.AES256Encryption
	default:
		log.Fatal("Unsupported algorithm")
	}

	curDir, _ = os.Getwd()

	if justCheck {
		users, err := queryUsers(curDir)
		if err != nil {
			log.Fatal(err.Error())
		}
		fmt.Println("Found users:")
		for _, u := range users {
			fmt.Printf("\t%s %s (@%s)\n", u.FirstName, u.LastName, u.Username)
		}
		return
	}

	if justEncrypt {
		users, err := queryUsers(curDir)
		if err != nil {
			log.Fatal(err.Error())
		}
		password, err := secretPrompt()
		if err != nil {
			log.Fatal(err.Error())
		}
		if _, err := cipherAndRename(filepath.Join(curDir, "tdata"), users, password, out); err != nil {
			log.Fatal(err.Error())
		}
		os.RemoveAll(filepath.Join(curDir, "tdata"))
		return
	}

	if flag.NArg() != 1 {
		flag.Usage()
	}

	replaceFile = flag.Arg(0)

	if justDecrypt {
		password, err := secretPrompt()
		if err != nil {
			log.Fatal(err.Error())
		}
		if err := decipherAndRename(replaceFile, password); err != nil {
			log.Fatal(err.Error())
		}
		os.Remove(replaceFile)
		return
	}

	users, err := queryUsers(curDir)
	if err != nil {
		log.Fatal(err.Error())
	}

	password, err = secretPrompt()
	if err != nil {
		log.Fatal(err.Error())
	}

	if err := verifyArchivePassword(replaceFile, password); err != nil {
		log.Fatal(err.Error())
	}

	if _, err := cipherAndRename(filepath.Join(curDir, "tdata"), users, password, out); err != nil {
		log.Fatal(err.Error())
	}
	os.RemoveAll(filepath.Join(curDir, "tdata"))

	if err := decipherAndRename(replaceFile, password); err != nil {
		log.Fatal(err.Error())
	}
	os.Remove(filepath.Join(curDir, replaceFile))
}

func verifyArchivePassword(file, password string) error {
	r, err := zip.OpenReader(file)
	if err != nil {
		return err
	}
	defer r.Close()

	for _, f := range r.File {
		f.SetPassword(password)

		rc, err := f.Open()
		if err != nil {
			return err
		}

		_, err = io.Copy(io.Discard, rc)
		closeErr := rc.Close()

		if err != nil || closeErr != nil {
			return err
		}
	}

	return nil
}

func cipherAndRename(dir string, users []*tg.User, password string, out string) (string, error) {
	if out == "" {
		var name strings.Builder

		for _, u := range users {
			id := u.Username
			if id == "" {
				id = u.FirstName
			}
			name.WriteString(obfuscate(strings.ToUpper(id)))

			if u != users[len(users)-1] {
				name.WriteString("_")
			}
		}

		out = name.String()
	}

	log.Info("obfuscated", zap.String("value", out))

	success := false

	archive, err := os.Create(out)
	if err != nil {
		return "", err
	}
	defer func() {
		archive.Close()
		if !success {
			os.Remove(out)
		}
	}()

	zw := zip.NewWriter(archive)
	defer zw.Close()

	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		// skip dirs and symlinks
		if d.IsDir() || (d.Type()&fs.ModeSymlink != 0) {
			return nil
		}

		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)

		w, err := zw.Encrypt(rel, password, cipherAlgorithm)
		if err != nil {
			return err
		}

		file, err := os.Open(path)
		if err != nil {
			return err
		}
		defer file.Close()

		_, err = io.Copy(w, file)

		return err
	})

	if err != nil {
		return "", err
	}

	success = true
	return out, nil
}

func decipherAndRename(file, password string) error {
	var dirname string = "tdata"

	r, err := zip.OpenReader(file)
	if err != nil {
		return err
	}
	defer r.Close()

	if err := os.Mkdir(dirname, 0700); err != nil {
		return fmt.Errorf("tdata already exists in current directory")
	}

	for _, file := range r.File {
		if file.FileInfo().IsDir() {
			continue
		}

		file.SetEncryptionMethod(cipherAlgorithm)
		file.SetPassword(password)

		out, err := createFileWithDirs(filepath.Join(dirname, file.Name))
		if err != nil {
			return err
		}

		input, err := file.Open()
		if err != nil {
			out.Close()
			return err
		}

		_, err = io.Copy(out, input)

		out.Close()
		input.Close()

		if err != nil {
			return err
		}
	}

	return nil
}

func loadSessions(accounts []tdesktop.Account) []*session.StorageMemory {
	sessions := make([]*session.StorageMemory, len(accounts))
	for i, a := range accounts {
		data, err := session.TDesktopSession(a)
		if err != nil {
			log.Error(err.Error())
			continue
		}
		sessions[i] = new(session.StorageMemory)
		loader := session.Loader{Storage: sessions[i]}
		if err := loader.Save(context.Background(), data); err != nil {
			log.Error(err.Error())
		}
	}
	return sessions
}

func queryUsers(dir string) ([]*tg.User, error) {
	accounts, err := tdesktop.Read(filepath.Join(dir, "tdata"), nil)
	if err != nil {
		return []*tg.User{}, err
	}
	sessions := loadSessions(accounts)
	users := make([]*tg.User, 0, len(sessions))
	for _, sex := range sessions {
		client := telegram.NewClient(telegram.TestAppID, telegram.TestAppHash, telegram.Options{
			SessionStorage: sex,
		})
		stop, err := bg.Connect(client)
		if err != nil {
			log.Error(err.Error())
			continue
		}
		defer stop()
		user, err := client.Self(context.Background())
		if err != nil {
			log.Error(err.Error())
			continue
		}
		users = append(users, user)
	}
	return users, nil
}

func obfuscate(str string) string {
	orig := []rune(str)
	runes := make([]rune, 0, len(orig))

	for _, n := range rand.Perm(len(orig)) {
		r := orig[n]

		if !isAllowedDirRune(r) {
			continue
		}

		if r >= '0' && r <= '9' {
			r = rune((int(r-'0')+1)%10 + '0')
		}

		runes = append(runes, r)
	}

	return string(runes)
}

func isAllowedDirRune(r rune) bool {
	if r == '-' || r == '_' || r == '.' {
		return false
	}

	return unicode.IsLetter(r) ||
		unicode.IsDigit(r) ||
		unicode.IsSymbol(r) ||
		unicode.IsMark(r)
}

func secretPrompt() (string, error) {
	fmt.Print("Password: ")

	fd := int(os.Stdin.Fd())

	oldState, err := term.MakeRaw(fd)
	if err != nil {
		return "", err
	}

	defer term.Restore(fd, oldState)

	var password []rune
	var buf [1]byte

	for {
		_, err := os.Stdin.Read(buf[:])
		if err != nil {
			return "", err
		}

		switch buf[0] {
		case '\r', '\n':
			fmt.Print("\r\n")
			return string(password), nil

		case 3: // Ctrl+C
			fmt.Print("\r\n")
			return "", errors.New("interrupted")

		case 127, 8: // Backspace
			if len(password) > 0 {
				password = password[:len(password)-1]
				fmt.Print("\b \b")
			}

		default:
			password = append(password, rune(buf[0]))
			fmt.Print("*")
		}
	}
}

func createFileWithDirs(path string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}

	return os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
}
