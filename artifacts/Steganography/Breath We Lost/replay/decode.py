lexicon = {
    'ash':'a', 'bog':'b', 'cap':'c', 'dew':'d',
    'elm':'e', 'fog':'f', 'gap':'g', 'hex':'h',
    'ivy':'i', 'jar':'j', 'kit':'k', 'log':'l',
    'mud':'m', 'net':'n', 'oak':'o', 'pod':'p',
    'qat':'q', 'rag':'r', 'sap':'s', 'tar':'t',
    'urn':'u', 'vet':'v', 'web':'w', 'axe':'x',
    'yam':'y', 'zip':'z', 'ape':'A', 'bat':'B',
    'cup':'C', 'fin':'F', 'pin':'P', 'sun':'S',
    'tin':'T', 'yak':'Y', 'rut':'_', 'den':'{',
    'lid':'}'
}

msg = "bat yak pin ape sun sun rut cup tin fin den elm net dew urn rag elm rut ash net dew rut sap urn rag vet ivy vet elm lid"
tokens = msg.split()

print("=== QUARANTINE TRANSMISSION ===")
print("Lexicon entries:", len(lexicon))
print("Transmission tokens:", len(tokens))

print("\n=== TOKEN SUBSTITUTION ===")
for i in range(0, len(tokens), 5):
    print("  ".join(f"{t} -> {lexicon[t]}" for t in tokens[i:i+5]))

print("\n=== RECOVERED FLAG ===")
print("".join(lexicon[t] for t in tokens))
