#!/usr/bin/env ruby

require 'fileutils'

VER = "0.9.1"

FLAGS = {
	'R' => 'PIV_SUPPORT_RSA',
	'E' => 'PIV_SUPPORT_EC',
	'e' => 'PIV_SUPPORT_ECCP384',
	'S' => 'PIV_STRICT_CONTACTLESS',
	'A' => 'YKPIV_ATTESTATION',
	'x' => 'APPLET_EXTLEN',
	'L' => 'APPLET_LOW_TRANSIENT',
	'a' => 'PIV_SUPPORT_AES',
	'D' => 'PIV_SUPPORT_3DES',
	'C' => 'PIV_CERT_METADATA_FALLBACK'
}

def build(ver, jcver, flags)
	sdk = File.join(ENV.fetch('JC_SDKS'), "#{jcver}_kit")
	properties = FLAGS.map do |letter, name|
		"-D#{name}=#{flags.include?(letter)}"
	end
	env = { 'JC_HOME' => sdk, 'JC_CLASSIC_HOME' => sdk }
	abort "Build failed for #{jcver} #{flags}" unless
	    system(env, 'ant', *properties, 'clean', 'dist')
	FileUtils.mv('bin/PivApplet.cap', "dist/PivApplet-#{ver}-#{jcver}-#{flags}.cap")
end

FileUtils.mkdir_p('dist')
build(VER, 'jc221', 'RSaD')
build(VER, 'jc221', 'RSAaD')
build(VER, 'jc221', 'RSLaD')
build(VER, 'jc221', 'RSLD')

build(VER, 'jc222', 'RSAaD')
build(VER, 'jc222', 'RSAxaD')
build(VER, 'jc222', 'RAxaD')
build(VER, 'jc222', 'RSxLD')

build(VER, 'jc304', 'ESxLaD')
build(VER, 'jc304', 'EexLaD')
build(VER, 'jc304', 'EexLaDC')
build(VER, 'jc304', 'REexLaD')
build(VER, 'jc304', 'REexLaDC')
build(VER, 'jc304', 'RSxLaD')
build(VER, 'jc304', 'REeSAa')
build(VER, 'jc304', 'REeSAaD')
build(VER, 'jc304', 'REeSAxa')
build(VER, 'jc304', 'REeSAxaD')
build(VER, 'jc304', 'REeAxaD')
