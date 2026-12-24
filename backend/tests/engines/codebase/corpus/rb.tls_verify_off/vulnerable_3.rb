# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def fetch(params)
    HTTParty.get(params[:url], verify: false)
  end
end
