# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def client(params)
    Faraday.new(params[:url], ssl: { ca_file: CA_FILE })
  end
end
