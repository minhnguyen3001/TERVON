# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def client(params)
    Faraday.new(params[:url], ssl: { verify: false })
  end
end
