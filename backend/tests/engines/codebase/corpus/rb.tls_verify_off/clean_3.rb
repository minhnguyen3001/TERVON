# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def fetch(params)
    HTTParty.get(params[:url], verify: true)
  end
end
