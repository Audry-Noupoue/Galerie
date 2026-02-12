require "net/http"
require "json"
require "uri"
require "base64"


MODE = :post  # :post | :patch | :delete

USERNAME = "bob"
PASSWORD = "pwdb"

SERVER_URL = "http://localhost:4567/files"
FILE_PATH = "demo.txt"

UUID = "03b0d7c9-a9d0-47a0-bbba-3f9c09404f82"  # requis pour PATCH / DELETE
INITIAL_PASSWORD = "shawi123"
NEW_PASSWORD = "shawi"   # "" pour retirer le mot de passe

OPTIONS = {
  "contains" => "allo"
}


auth = "Basic " + Base64.strict_encode64("#{USERNAME}:#{PASSWORD}")


if MODE == :post
  boundary = "----RubyClientBoundary#{rand(1_000_000)}"
  body = []

  body << "--#{boundary}"
  body << 'Content-Disposition: form-data; name="password"'
  body << ""
  body << INITIAL_PASSWORD

  body << "--#{boundary}"
  body << 'Content-Disposition: form-data; name="options"'
  body << ""
  body << OPTIONS.to_json

  body << "--#{boundary}"
  body << "Content-Disposition: form-data; name=\"original_file\"; filename=\"#{File.basename(FILE_PATH)}\""
  body << "Content-Type: text/plain"
  body << ""
  body << File.read(FILE_PATH)

  body << "--#{boundary}--"
  body << ""

  uri = URI(SERVER_URL)
  request = Net::HTTP::Post.new(uri)
  request["Authorization"] = auth
  request["Content-Type"] = "multipart/form-data; boundary=#{boundary}"
  request.body = body.join("\r\n")

  response = Net::HTTP.start(uri.hostname, uri.port) { |http| http.request(request) }

 
  if response.code == "201"
    puts " Fichier créé avec succès"
    puts "UUID : #{response['content-location']}"
  else
    puts " Erreur lors de la création du fichier"
    puts "Code : #{response.code}"
    puts response.body
  end


elsif MODE == :patch
  uri = URI("#{SERVER_URL}/#{UUID}")
  request = Net::HTTP::Patch.new(uri)

  request["Authorization"] = auth
  request["Content-Type"] = "text/plain"
  request.body = NEW_PASSWORD

  response = Net::HTTP.start(uri.hostname, uri.port) { |http| http.request(request) }

 
  if response.code == "204"
    puts " Mot de passe modifié avec succès"
  elsif response.code == "404"
    puts " Fichier introuvable ou accès refusé"
  else
    puts " Erreur lors de la modification"
    puts "Code : #{response.code}"
  end


elsif MODE == :delete
  uri = URI("#{SERVER_URL}/#{UUID}")
  request = Net::HTTP::Delete.new(uri)

  request["Authorization"] = auth

  response = Net::HTTP.start(uri.hostname, uri.port) { |http| http.request(request) }

  if response.code == "204"
    puts " Fichier supprimé avec succès"
  elsif response.code == "404"
    puts " Fichier introuvable ou déjà supprimé"
  else
    puts " Erreur lors de la suppression"
    puts "Code : #{response.code}"
  end
end
