package devices

// The file inspector must use the archive reader's exact spelling rules,
// including the canonical, unicast MAC and the restricted zone name.
func (k Key) ValidArchiveZone() bool { return archiveZone.MatchString(k.Zone) }
func (k Key) ValidArchiveMAC() bool  { return k.MAC != "" && k.MAC == canonicalMAC(k.MAC) }
