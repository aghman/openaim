package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"

	pb "github.com/aghman/openaim/internal/apipb"
)

var cmdBackup = &command{
	name: "backup", synopsis: "export --out FILE [--from OLD] [--force] [--show-phrase] [--passphrase-file FILE]",
	summary: "write an encrypted backup of the identity and buddy list",
	help: `The backup (spec/backup.md) holds the identity seed and the buddy list,
encrypted under a passphrase you choose. The passphrase comes from
--passphrase-file, else $OPENAIM_BACKUP_PASSPHRASE, else a terminal prompt
(asked twice); it is never taken as a command-line argument.

The recovery key's secret is kept only in backup files, never by the
daemon (spec/backup.md §5). To keep it in the new backup, pass an earlier
backup that has it (the one openaimd init wrote) with --from OLD. OLD opens
with --from-passphrase-file, else the new backup's passphrase. Without --from
the new backup has no recovery key: keep the one that does.

The file is written atomically and readable only by you (mode 0600; on
Windows, an ACL that admits only your account). An existing file is not
overwritten unless --force is given. --show-phrase also prints the 24-word
recovery phrase. The file may also be given as the argument after "export".
`,
	setup: func(fs *flag.FlagSet) runFunc {
		out := fs.String("out", "", "file to write the backup to")
		force := fs.Bool("force", false, "overwrite an existing file")
		showPhrase := fs.Bool("show-phrase", false, "also print the 24-word recovery phrase")
		passFile := fs.String("passphrase-file", "", "read the backup passphrase from this file")
		from := fs.String("from", "", "an earlier backup whose recovery key to carry over")
		fromPassFile := fs.String("from-passphrase-file", "", "read --from's passphrase from this file (default: the new backup's)")
		return func(ctx context.Context, cl *cli, args []string) error {
			if len(args) == 0 || args[0] != "export" {
				if len(args) == 0 {
					return usageErrorf("missing subcommand (export)")
				}
				return usageErrorf("unknown backup subcommand %q", args[0])
			}
			args = args[1:]
			if err := nargs(args, 0, 1); err != nil {
				return err
			}
			path := *out
			if len(args) == 1 {
				if path != "" {
					return usageErrorf("give the file once: --out or an argument")
				}
				path = args[0]
			}
			if path == "" {
				return usageErrorf("missing --out FILE")
			}
			return cl.backupExport(ctx, backupOpts{path: path, force: *force, showPhrase: *showPhrase, passFile: *passFile,
				from: *from, fromPassFile: *fromPassFile})
		}
	},
}

type backupOpts struct {
	path, passFile, from, fromPassFile string
	force, showPhrase                  bool
}

// maxBackupFile bounds the --from file.
const maxBackupFile = 16<<20 + 1024

func (cl *cli) backupExport(ctx context.Context, o backupOpts) error {
	path, force, showPhrase := o.path, o.force, o.showPhrase
	var prev []byte
	if o.from != "" {
		f, err := os.Open(o.from)
		if err != nil {
			return fmt.Errorf("--from: %w", err)
		}
		prev, err = io.ReadAll(io.LimitReader(f, maxBackupFile+1))
		f.Close()
		if err != nil {
			return fmt.Errorf("--from: %w", err)
		}
		if len(prev) > maxBackupFile {
			return fmt.Errorf("--from: %s is too large to be a backup file", clean(o.from))
		}
	} else if o.fromPassFile != "" {
		return usageErrorf("--from-passphrase-file needs --from")
	}
	if !force {
		if _, err := os.Lstat(path); err == nil {
			return fmt.Errorf("%s exists; use --force to overwrite it", path)
		}
	}
	// Fail on a missing daemon before asking for a passphrase.
	if _, err := cl.client(); err != nil {
		return err
	}
	pass, err := cl.backupPassphrase(o.passFile)
	if err != nil {
		return err
	}
	defer clear(pass)
	var prevPass []byte
	if o.fromPassFile != "" {
		if prevPass, err = cl.readPassphraseFile(o.fromPassFile); err != nil {
			return err
		}
		defer clear(prevPass)
	}
	r, err := unary(ctx, cl, rpcExportBackup, &pb.ExportBackupRequest{Passphrase: pass, IncludeRecoveryPhrase: showPhrase,
		PreviousBackup: prev, PreviousPassphrase: prevPass})
	if err != nil {
		return err
	}
	if err := writePrivateFile(path, r.GetBackup(), force); err != nil {
		return err
	}
	abs, _ := filepath.Abs(path)
	if cl.g.json {
		obj := map[string]any{"path": abs, "bytes": len(r.GetBackup()), "includes_recovery_key": r.GetIncludesRecoveryKey(),
			"recovery_key": r.GetRecoveryKey()}
		if showPhrase {
			obj["recovery_phrase"] = r.GetRecoveryPhrase()
		}
		return cl.emit(obj)
	}
	fmt.Fprintf(cl.e.stdout, "Wrote encrypted backup to %s (%d bytes).\n", clean(abs), len(r.GetBackup()))
	fmt.Fprintln(cl.e.stdout, "Keep it and its passphrase safe: together they are your identity.")
	switch {
	case r.GetIncludesRecoveryKey():
		fmt.Fprintln(cl.e.stdout, "It holds your recovery key.")
	case r.GetRecoveryKey() != "":
		fmt.Fprintln(cl.e.stdout, "It does NOT hold your recovery key (the daemon never keeps it). Keep the backup")
		fmt.Fprintln(cl.e.stdout, "that does, or make this one from it: openaim backup export --from OLD ...")
	}
	if showPhrase {
		fmt.Fprintln(cl.e.stdout)
		printPhrase(cl.e.stdout, r.GetRecoveryPhrase())
	}
	return nil
}

// readPassphraseFile reads a passphrase from a file, without its trailing
// newline, and warns if other users can read the file.
func (cl *cli) readPassphraseFile(file string) ([]byte, error) {
	fi, err := os.Stat(file)
	if err != nil {
		return nil, fmt.Errorf("passphrase file: %w", err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		fmt.Fprintf(cl.e.stderr, "openaim: warning: %s is readable by other users (mode %04o)\n", clean(file), fi.Mode().Perm())
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("passphrase file: %w", err)
	}
	b = bytes.TrimSuffix(bytes.TrimSuffix(b, []byte("\n")), []byte("\r"))
	if len(b) == 0 {
		return nil, errors.New("passphrase file is empty")
	}
	return b, nil
}

// backupPassphrase reads the passphrase from the file, the environment or
// the terminal (twice), in that order.
func (cl *cli) backupPassphrase(file string) ([]byte, error) {
	if file != "" {
		return cl.readPassphraseFile(file)
	}
	if p := cl.e.getenv(EnvBackupPassphrase); p != "" {
		return []byte(p), nil
	}
	if cl.e.readSecret == nil {
		return nil, fmt.Errorf("no backup passphrase: use --passphrase-file or $%s when not on a terminal", EnvBackupPassphrase)
	}
	p, err := cl.e.readSecret("Backup passphrase: ")
	if err != nil {
		return nil, err
	}
	if len(p) == 0 {
		return nil, errors.New("empty passphrase")
	}
	again, err := cl.e.readSecret("Repeat passphrase: ")
	if err != nil {
		return nil, err
	}
	defer clear(again)
	if !bytes.Equal(p, again) {
		clear(p)
		return nil, errors.New("passphrases don't match")
	}
	return p, nil
}

// writePrivateFile writes data to path, readable only by us (see
// createPrivateTemp), atomically: a temporary file in the same directory is
// synced and then moved into place, keeping its permissions.
// Without force it never replaces an existing file, even one created while
// we were writing.
func writePrivateFile(path string, data []byte, force bool) error {
	dir := filepath.Dir(path)
	f, err := createPrivateTemp(dir, "."+filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // no-op after a rename; drops the extra link otherwise
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if force {
		err = os.Rename(tmp, path)
	} else if err = os.Link(tmp, path); err != nil {
		if _, serr := os.Lstat(path); serr == nil {
			return fmt.Errorf("%s exists; use --force to overwrite it", path)
		}
		// No hard links here (some filesystems): the existence check above
		// will have to do.
		err = os.Rename(tmp, path)
	}
	if err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		d.Sync() // best effort: make the new name durable
		d.Close()
	}
	return nil
}
