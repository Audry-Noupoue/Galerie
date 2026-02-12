require "bundler/inline"

gemfile do
  source "http://rubygems.org"

  gem "sinatra-contrib"
  gem "rackup"
  gem "puma"
end

require "sinatra/base"
require "sinatra/reloader"
require "openssl"
require "securerandom"
require "json"
require_relative "auth.rb"
require "date"

# SHA_KEY = "th3Superkey!" # Salt de hachage

FILES_DB = File.join __dir__, "files.json"


unless File.exists?(FILES_DB)
  File.write(FILES_DB, "[]")   # un tableau JSON vide
end

class CustomAuth < Sinatra::Base

  configure :development do
    register Sinatra::Reloader
  end

  def load_files
    JSON.parse File.read(FILES_DB), symbolize_names: true rescue []
  end

  # Méthode utilitaire : sauvegarde la DB
  def save_files(data)
    File.write(FILES_DB, JSON.pretty_generate(data))
  end
  
  # Hachage SHA256 sécurisé
  def sha256(value)
    return nil if value.nil? || value.empty?
    OpenSSL::HMAC.hexdigest("sha256", SHA_KEY, value)
  end

  
  def authorize
        auth =  Rack::Auth::Basic::Request.new(request.env) 

        return unless auth.provided? && auth.basic? && auth.credentials

        username, password = auth.credentials 
        # auth.credentials est ["username", "password"]
        # https://docs.ruby-lang.org/en/3.1/syntax/assignment_rdoc.html#label-Array+Decomposition
        
        @user = authenticate(username, password)
        
        # if username == "admin" && sha256(password) == "71b0e3e2c9d25193a93bf31beaed7c3cf08d2d39a37e52f79366af1b7f6bf9d6" # sha256("pwda")
        #    @user = username
        # end
  end


  before do
    authorize
  end

  def guard!
        auth_required = [
            401,
            { "WWW-Authenticate" => "Basic" },
            "Provide a username and password through Basic HTTP authentication"
        ]

        # HALT interrompt IMMEDIATEMENT la requête et retourne le resultat
        halt auth_required unless @user
  end

  
  get "/" do
    File.read("gallery.html")   
  end

  get "/files" do

    files = load_files

    current_user =
    if @user.is_a?(Hash)
      @user[:username] || @user["username"]
    else
      @user
    end

    result = files.map do |f|
       is_mine = (f[:owner] == current_user)
       p(@user)
       p(is_mine)
      {
        uuid:      f[:uuid],
        name:      f[:name],
        timestamp: f[:timestamp],
        private:   !f[:password].nil?,
        mine:      is_mine
      }
      
    end

    files = result.sort_by do |f|
      [
        f[:mine] ? 0 : 1,
        -DateTime.parse(f[:timestamp]).strftime("%Q").to_i,
        f[:name],

      ] 
      
    end

    
    content_type :json
    files.to_json
    #result.to_json
  end

   
  get '/files/:uuid' do
    uuid = params[:uuid]
    pass = request.env["rack.request.query_hash"]["pass"]

    @files = JSON.parse(File.read(FILES_DB), symbolize_names: true)

    file = @files.find { |f| f[:uuid] == uuid  }

    halt 404, "File not found" unless file

    if file[:password].nil? || file[:password].empty?
      return file.to_json
    end

    unless pass == file[:password]
      halt 403, "Access denied"
    end

    file.to_json
  end

  get "/login" do

    guard!
    redirect "/", 303
   
  end


  post "/files" do
    guard!  # authentification

    unless params[:original_file]&.dig(:tempfile)
      halt 400, "Missing original_file"
    end

    original_file = params[:original_file][:tempfile].read
    original_name = params[:original_file][:filename]
    password      = params[:password]
    options       = params[:options] ? JSON.parse(params[:options]) : {}

    uuid = SecureRandom.uuid
    Dir.mkdir("storage") unless Dir.exist?("storage")
    output_path = File.join("storage", "#{uuid}.txt")

    # ---------------------------
    # Construction sécurisée du filtre jq
    # ---------------------------
    jq_parts = []

    # Filtre "contains" (ligne contenant un mot)
    if options["contains"]
      word = options["contains"]
      jq_parts << "select(tostring | contains(\"#{word}\"))"
    end

    # Filtre principal (par défaut ".")
    base_filter = options["filter"] || "."
    
    # Calcul sum si demandé
    if options["sum"] == true
      # On sécurise pour éviter les erreurs sur null
      jq_parts << "(#{base_filter}? // empty) | add"
    else
      jq_parts << base_filter
    end

    # Concaténation des parties
    jq_filter = jq_parts.join(" | ")


    puts "JQ FILTER = #{jq_filter}"


    # ---------------------------
    # Exécution jq
    # ---------------------------
    File.write("/tmp/input.json", original_file)

    jq_cmd = %(jq '#{jq_filter}' /tmp/input.json > #{output_path})
    system(jq_cmd) or halt 400, "jq failed"

    transformed_content = File.read(output_path)

    # ---------------------------
    # Sauvegarde metadata
    # ---------------------------
    files = load_files
    files << {
      uuid: uuid,
      name: original_name,
      timestamp: Time.now.strftime("%F %T"),
      password: password.to_s.empty? ? nil : password,
      owner: @user[:username],
      options: options
    }

    save_files(files)

    headers "Content-Location" => "/files/#{uuid}"
    status 201
    transformed_content
  end

  patch "/files/:uuid" do
    guard!  # Authentification

    uuid = params[:uuid]
    new_password = request.body.read.strip  # le mot de passe est dans le body

    files = load_files
    file = files.find { |f| f[:uuid] == uuid }

    # Si le fichier n'existe pas ou pas le propriétaire
    unless file && file[:owner] == @user[:username]
      halt 404, "File not found"
    end

    # Mettre à jour le mot de passe (vide = suppression)
    file[:password] = new_password.empty? ? nil : new_password

    # Sauvegarder
    save_files(files)

    status 204  # No Content
  end

  delete "/files/:uuid" do
    guard!   # authentification obligatoire

    uuid = params[:uuid]
    files = load_files

    # utilisateur courant
    current_user =
      if @user.is_a?(Hash)
        @user[:username]
      else
        @user
      end

    # trouver le fichier
    file = files.find { |f| f[:uuid] == uuid }

    # uuid invalide ou pas propriétaire
    halt 404, "File not found" unless file && file[:owner] == current_user

    # supprimer le fichier stocké
    path = File.join("storage", "#{uuid}.txt")
    File.delete(path) if File.exist?(path)

    # supprimer les métadonnées
    files.reject! { |f| f[:uuid] == uuid }
    save_files(files)

    status 204
  end



  

  run! if app_file == $0
end
